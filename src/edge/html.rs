use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::{Rc, Weak};

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{Attribute, Namespace, ParseOpts, QualName, ns, parse_document};
use markup5ever_rcdom::{Handle, NodeData, RcDom};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

use super::{MAX_PAGE_BODY, MAX_SCRIPTS, nonce::Binding, sha256};
use crate::input::Result;

const MAX_NODES: usize = 24_000;
const MAX_TREE_DEPTH: usize = 128;
// Each source attribute needs a separator and a name byte. Only parser copies
// can exceed this document budget within the accepted response-body size.
const MAX_ATTRIBUTES: usize = MAX_PAGE_BODY / 2;
// More than fivefold headroom over the documentation workload's 11 attributes
// per element, while bounding duplicate-name scans and formatting copies.
const MAX_ELEMENT_ATTRIBUTES: usize = 64;
// Allow long URLs/comments; cap a buffered tag or deferred table text at 64 feeds.
const MAX_BUFFERED_INPUT: usize = 8192;
// Reserve at most 32,768 creations per feed: 128 input bytes times twice the
// 128-level nesting bound, including reconstruction and implied elements.
const MAX_FEED_CREATIONS: usize = 32_768;
const PARSE_CHUNK: usize = MAX_FEED_CREATIONS / (2 * MAX_TREE_DEPTH);

struct ParseState {
    retained_created: Cell<usize>,
    retained_attributes: Cell<usize>,
    limited: Cell<bool>,
    malformed: Cell<bool>,
    expired: Cell<bool>,
    deadline: Cell<Option<Instant>>,
    progressed: Cell<bool>,
    #[cfg(test)]
    creations: Cell<usize>,
    #[cfg(test)]
    peak_feed_creations: Cell<usize>,
    #[cfg(test)]
    feeds: Cell<usize>,
    #[cfg(test)]
    finishes: Cell<usize>,
}

impl Default for ParseState {
    fn default() -> Self {
        Self {
            retained_created: Cell::new(1), // The document node already exists.
            retained_attributes: Cell::new(0),
            limited: Cell::new(false),
            malformed: Cell::new(false),
            expired: Cell::new(false),
            deadline: Cell::new(None),
            progressed: Cell::new(false),
            #[cfg(test)]
            creations: Cell::new(0),
            #[cfg(test)]
            peak_feed_creations: Cell::new(0),
            #[cfg(test)]
            feeds: Cell::new(0),
            #[cfg(test)]
            finishes: Cell::new(0),
        }
    }
}

impl ParseState {
    fn check_deadline(&self) -> bool {
        if self
            .deadline
            .get()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.expired.set(true);
        }
        !self.expired.get()
    }

    // Every mutation, including hooks with no effect in RcDom, uses this gate.
    fn can_mutate(&self) -> bool {
        self.check_deadline() && !self.limited.get() && !self.malformed.get()
    }

    fn retain(&self, nodes: usize, attributes: usize) -> bool {
        if nodes > MAX_NODES - self.retained_created.get()
            || attributes > MAX_ATTRIBUTES - self.retained_attributes.get()
        {
            self.limited.set(true);
            return false;
        }
        self.retained_created
            .set(self.retained_created.get() + nodes);
        self.retained_attributes
            .set(self.retained_attributes.get() + attributes);
        self.progressed.set(true);
        true
    }

    fn creation(&self, _nodes: usize) {
        #[cfg(test)]
        self.creations.set(self.creations.get() + _nodes);
    }

    fn outcome(&self) -> Result<()> {
        if self.expired.get() {
            Err("deadline_exceeded")
        } else if self.limited.get() {
            Err("page_tree_limit")
        } else if self.malformed.get() {
            Err("page_malformed_html")
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct BoundedDom<S = RcDom> {
    dom: S,
    state: Rc<ParseState>,
    depths: RefCell<HashMap<usize, usize>>,
}

fn parent_of(node: &Handle) -> Option<Handle> {
    let parent = node.parent.take();
    let result = parent.as_ref().and_then(Weak::upgrade);
    node.parent.set(parent);
    result
}

impl<S> BoundedDom<S> {
    fn depth(&self, node: &Handle) -> usize {
        if let Some(depth) = self.depths.borrow().get(&(Rc::as_ptr(node) as usize)) {
            return *depth;
        }
        // New detached nodes and the document are roots. Attached nodes,
        // including template fragments, receive depths before each mutation.
        0
    }

    fn subtree_fits(&self, node: &Handle, depth: usize) -> bool {
        let mut pending = vec![(node.clone(), depth)];
        let mut visited = 0;
        while let Some((node, depth)) = pending.pop() {
            visited += 1;
            if depth > MAX_TREE_DEPTH || visited > MAX_NODES {
                self.state.limited.set(true);
                return false;
            }
            if !self.state.check_deadline() {
                return false;
            }
            self.depths
                .borrow_mut()
                .insert(Rc::as_ptr(&node) as usize, depth);
            pending.extend(
                node.children
                    .borrow()
                    .iter()
                    .map(|child| (child.clone(), depth + 1)),
            );
            if let NodeData::Element {
                template_contents, ..
            } = &node.data
                && let Some(contents) = template_contents.borrow().as_ref()
            {
                pending.push((contents.clone(), depth + 1));
            }
        }
        true
    }

    fn child_fits(
        &self,
        parent: &Handle,
        child: &NodeOrText<Handle>,
        previous: Option<&Handle>,
    ) -> bool {
        let depth = self.depth(parent);
        match child {
            NodeOrText::AppendNode(node) => self.subtree_fits(node, depth + 1),
            NodeOrText::AppendText(_) => {
                if depth == MAX_TREE_DEPTH {
                    self.state.limited.set(true);
                    return false;
                }
                if previous.is_some_and(|node| matches!(node.data, NodeData::Text { .. })) {
                    true
                } else {
                    self.state.creation(1);
                    self.state.retain(1, 0)
                }
            }
        }
    }

    fn before_sibling_fits(&self, sibling: &Handle, child: &NodeOrText<Handle>) -> bool {
        let Some(parent) = parent_of(sibling) else {
            self.state.limited.set(true);
            return false;
        };
        let children = parent.children.borrow();
        let Some(index) = children.iter().position(|node| Rc::ptr_eq(node, sibling)) else {
            self.state.limited.set(true);
            return false;
        };
        self.child_fits(
            &parent,
            child,
            index.checked_sub(1).and_then(|index| children.get(index)),
        )
    }
}

// Re-check all TreeSink methods on upgrades; selectedcontent cloning is deliberately disabled.
impl<S: TreeSink<Handle = Handle, Output = S>> TreeSink for BoundedDom<S> {
    type Handle = Handle;
    type Output = Self;
    type ElemName<'a>
        = S::ElemName<'a>
    where
        S: 'a;

    fn finish(self) -> Self {
        Self {
            dom: self.dom.finish(),
            state: self.state,
            depths: self.depths,
        }
    }

    fn parse_error(&self, msg: Cow<'static, str>) {
        // Missing doctype in the initial insertion mode is recoverable. This
        // latch only sets; diagnostics are not retained in the discarded tree.
        if !msg.starts_with("Unexpected token ") || !msg.ends_with(" in insertion mode Initial") {
            self.state.malformed.set(true);
        }
    }

    fn get_document(&self) -> Handle {
        self.dom.get_document()
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> Self::ElemName<'a> {
        self.dom.elem_name(target)
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> Handle {
        self.state.creation(1 + usize::from(flags.template));
        let keep = self.state.can_mutate()
            && if attrs.len() > MAX_ELEMENT_ATTRIBUTES {
                self.state.limited.set(true);
                false
            } else {
                self.state
                    .retain(1 + usize::from(flags.template), attrs.len())
            };
        // The builder still needs names, integration flags and template fragments
        // after rejection; detached placeholders retain no attribute vectors.
        let node = self
            .dom
            .create_element(name, if keep { attrs } else { Vec::new() }, flags);
        if keep {
            // A freed node address may be reused by a new detached element.
            self.depths
                .borrow_mut()
                .remove(&(Rc::as_ptr(&node) as usize));
            if let NodeData::Element {
                template_contents, ..
            } = &node.data
                && let Some(contents) = template_contents.borrow().as_ref()
            {
                self.depths
                    .borrow_mut()
                    .remove(&(Rc::as_ptr(contents) as usize));
            }
        }
        node
    }

    fn create_comment(&self, text: StrTendril) -> Handle {
        self.state.creation(1);
        let keep = self.state.can_mutate() && self.state.retain(1, 0);
        self.dom
            .create_comment(if keep { text } else { StrTendril::new() })
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Handle {
        self.state.creation(1);
        let keep = self.state.can_mutate() && self.state.retain(1, 0);
        if keep {
            self.dom.create_pi(target, data)
        } else {
            self.dom.create_pi(StrTendril::new(), StrTendril::new())
        }
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        if self.state.can_mutate()
            && self.child_fits(parent, &child, parent.children.borrow().last())
        {
            self.state.progressed.set(true);
            self.dom.append(parent, child);
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        prev_element: &Handle,
        child: NodeOrText<Handle>,
    ) {
        if self.state.can_mutate() {
            let fits = if parent_of(element).is_some() {
                self.before_sibling_fits(element, &child)
            } else {
                self.child_fits(prev_element, &child, prev_element.children.borrow().last())
            };
            if fits {
                self.state.progressed.set(true);
                self.dom
                    .append_based_on_parent_node(element, prev_element, child);
            }
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        if self.state.can_mutate() && self.state.retain(1, 0) {
            self.state.creation(1);
            self.dom
                .append_doctype_to_document(name, public_id, system_id);
        }
    }

    fn mark_script_already_started(&self, node: &Handle) {
        if self.state.can_mutate() {
            self.dom.mark_script_already_started(node);
        }
    }

    fn pop(&self, node: &Handle) {
        if self.state.can_mutate() {
            self.dom.pop(node);
        }
    }

    fn get_template_contents(&self, target: &Handle) -> Handle {
        self.dom.get_template_contents(target)
    }

    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        self.dom.same_node(x, y)
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        if self.state.can_mutate() {
            self.dom.set_quirks_mode(mode);
        }
    }

    fn append_before_sibling(&self, sibling: &Handle, new_node: NodeOrText<Handle>) {
        if self.state.can_mutate() && self.before_sibling_fits(sibling, &new_node) {
            self.state.progressed.set(true);
            self.dom.append_before_sibling(sibling, new_node);
        }
    }

    fn add_attrs_if_missing(&self, target: &Handle, attrs: Vec<Attribute>) {
        if self.state.can_mutate() {
            if let NodeData::Element {
                attrs: existing, ..
            } = &target.data
            {
                let existing = existing.borrow();
                let added = attrs
                    .iter()
                    .filter(|attr| !existing.iter().any(|old| old.name == attr.name))
                    .count();
                if attrs.len() > MAX_ELEMENT_ATTRIBUTES
                    || existing.len() + added > MAX_ELEMENT_ATTRIBUTES
                {
                    self.state.limited.set(true);
                    return;
                }
                if !self.state.retain(0, added) {
                    return;
                }
            }
            self.dom.add_attrs_if_missing(target, attrs);
        }
    }

    fn associate_with_form(
        &self,
        target: &Handle,
        form: &Handle,
        nodes: (&Handle, Option<&Handle>),
    ) {
        if self.state.can_mutate() {
            self.dom.associate_with_form(target, form, nodes);
        }
    }

    fn remove_from_parent(&self, target: &Handle) {
        if self.state.can_mutate() && self.subtree_fits(target, 0) {
            self.dom.remove_from_parent(target);
        }
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        if self.state.can_mutate() {
            let depth = self.depth(new_parent);
            if node
                .children
                .borrow()
                .iter()
                .all(|child| self.subtree_fits(child, depth + 1))
            {
                self.state.progressed.set(true);
                self.dom.reparent_children(node, new_parent);
            }
        }
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &Handle) -> bool {
        self.dom.is_mathml_annotation_xml_integration_point(handle)
    }

    fn set_current_line(&self, line_number: u64) {
        if self.state.can_mutate() {
            self.dom.set_current_line(line_number);
        }
    }

    fn allow_declarative_shadow_roots(&self, intended_parent: &Handle) -> bool {
        self.dom.allow_declarative_shadow_roots(intended_parent)
    }

    fn attach_declarative_shadow(
        &self,
        location: &Handle,
        template: &Handle,
        attrs: &[Attribute],
    ) -> bool {
        self.state.can_mutate()
            && self
                .dom
                .attach_declarative_shadow(location, template, attrs)
    }

    fn maybe_clone_an_option_into_selectedcontent(&self, _option: &Handle) {
        // Accepted select content cannot contain a selectedcontent destination.
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Inventory {
    pub external: BTreeMap<Url, usize>,
    pub inline: BTreeMap<String, usize>,
    pub nonce_matched: bool,
    pub invalid: usize,
    /// Frames, objects, embeds and meta refreshes, whose documents are not checked.
    pub embedded: usize,
}

pub fn is_utf8_label(label: &str) -> bool {
    [
        "unicode-1-1-utf-8",
        "unicode11utf8",
        "unicode20utf8",
        "utf-8",
        "utf8",
        "x-unicode20utf8",
    ]
    .iter()
    .any(|value| label.eq_ignore_ascii_case(value))
}

fn parse_tree(text: &str, deadline: Instant, chunk_size: usize) -> Result<RcDom> {
    parse_into_tree(text, deadline, chunk_size, BoundedDom::<RcDom>::default())
}

fn parse_into_tree(
    mut text: &str,
    deadline: Instant,
    chunk_size: usize,
    sink: BoundedDom,
) -> Result<RcDom> {
    let mut options = ParseOpts::default();
    options.tree_builder.exact_errors = true;
    options.tokenizer.exact_errors = true;
    options.tokenizer.discard_bom = false;
    let state = sink.state.clone();
    state.deadline.set(Some(deadline));
    let mut parser = parse_document(sink, options);
    let chunk_size = chunk_size.max(4);
    let mut buffered = 0;
    while !text.is_empty() {
        if Instant::now() >= deadline {
            return Err("deadline_exceeded");
        }
        let split = text.floor_char_boundary(text.len().min(chunk_size));
        let (chunk, remainder) = text.split_at(split);
        if buffered + chunk.len() > MAX_BUFFERED_INPUT {
            state.limited.set(true);
            return Err("page_tree_limit");
        }
        state.progressed.set(false);
        #[cfg(test)]
        {
            state.creations.set(0);
            state.feeds.set(state.feeds.get() + 1);
        }
        parser.process(StrTendril::from_slice(chunk));
        #[cfg(test)]
        state
            .peak_feed_creations
            .set(state.peak_feed_creations.get().max(state.creations.get()));
        state.outcome()?;
        buffered = if state.progressed.get() {
            chunk.len()
        } else {
            buffered + chunk.len()
        };
        text = remainder;
    }
    if Instant::now() >= deadline {
        return Err("deadline_exceeded");
    }
    #[cfg(test)]
    {
        state.creations.set(0);
        state.finishes.set(state.finishes.get() + 1);
    }
    let dom = parser.finish();
    #[cfg(test)]
    state
        .peak_feed_creations
        .set(state.peak_feed_creations.get().max(state.creations.get()));
    state.outcome()?;
    Ok(dom.dom)
}

pub fn has_base_policy(value: &[u8]) -> bool {
    value
        .windows(b"base-uri".len())
        .any(|part| part.eq_ignore_ascii_case(b"base-uri"))
}

pub fn inventory(
    text: &str,
    document: &Url,
    deadline: Instant,
    base_policy: bool,
    binding: Option<Binding<'_>>,
) -> Result<Inventory> {
    let dom = parse_tree(text, deadline, PARSE_CHUNK)?;
    walk_tree(dom, document, deadline, base_policy, binding)
}

#[cfg(test)]
fn inventory_with_chunk(
    text: &str,
    document: &Url,
    deadline: Instant,
    chunk_size: usize,
    base_policy: bool,
) -> Result<Inventory> {
    let dom = parse_tree(text, deadline, chunk_size)?;
    walk_tree(dom, document, deadline, base_policy, None)
}

fn walk_tree(
    dom: RcDom,
    document: &Url,
    deadline: Instant,
    mut base_policy: bool,
    mut binding: Option<Binding<'_>>,
) -> Result<Inventory> {
    let mut base = None;
    let mut scripts = 0;
    let mut inline_position = 0;
    let mut candidate = None;
    let mut result = Inventory::default();
    let mut base_dependent = 0;
    let mut visited = 0;
    // Template contents start a fresh select scope and cannot affect document metadata.
    let mut pending = vec![(dom.document.clone(), 0, false, false)];
    while let Some((node, depth, in_template, in_select)) = pending.pop() {
        visited += 1;
        if visited > MAX_NODES || depth > MAX_TREE_DEPTH {
            return Err("page_tree_limit");
        }
        if Instant::now() >= deadline {
            return Err("deadline_exceeded");
        }
        let mut contents = None;
        let mut child_in_select = in_select;
        if let NodeData::Element {
            name,
            attrs,
            template_contents,
            ..
        } = &node.data
        {
            let attrs = attrs.borrow();
            let attr = |ns: Namespace, name: &str| {
                attrs
                    .iter()
                    .find(|attr| attr.name.ns == ns && &*attr.name.local == name)
                    .map(|attr| attr.value.as_ref())
            };
            let html = name.ns == ns!(html);
            let svg = name.ns == ns!(svg);
            let local: &str = name.local.as_ref();
            if let Some(bound) = &binding
                && attr(ns!(), "nonce").is_some_and(|value| value != bound.value)
            {
                binding = None;
            }
            if in_select
                && !(html && matches!(local, "option" | "optgroup" | "hr" | "script" | "template"))
            {
                return Err("page_malformed_html");
            }
            child_in_select |= html && local == "select";
            for attr in attrs.iter().filter(|attr| is_inline_script(attr)) {
                if scripts == MAX_SCRIPTS {
                    return Err("page_script_limit");
                }
                scripts += 1;
                *result
                    .inline
                    .entry(sha256(attr.value.as_bytes()))
                    .or_default() += 1;
            }
            if html
                && (matches!(local, "iframe" | "frame" | "object" | "embed")
                    || (local == "meta"
                        && attr(ns!(), "http-equiv").is_some_and(|value| {
                            value
                                .trim_matches(html_space)
                                .eq_ignore_ascii_case("refresh")
                        })))
            {
                result.embedded += 1;
            }
            // Template contents never set the document's encoding or base URL.
            if html && local == "meta" && !in_template {
                validate_charset(
                    attr(ns!(), "charset"),
                    attr(ns!(), "http-equiv"),
                    attr(ns!(), "content"),
                )?;
                if attr(ns!(), "http-equiv").is_some_and(|value| {
                    value
                        .trim_matches(html_space)
                        .eq_ignore_ascii_case("content-security-policy")
                }) {
                    binding = None;
                    base_policy |= attr(ns!(), "content")
                        .is_some_and(|value| has_base_policy(value.as_bytes()));
                }
            }
            if html
                && local == "base"
                && !in_template
                && let Some(href) = attr(ns!(), "href")
            {
                if base.is_some() {
                    result.invalid += 1;
                } else {
                    base = Some(match document.join(href) {
                        Ok(url) if !matches!(url.scheme(), "data" | "javascript") => url,
                        Ok(_) => document.clone(),
                        Err(_) => {
                            result.invalid += 1;
                            document.clone()
                        }
                    });
                }
            }
            if (html || svg) && local == "script" {
                if scripts == MAX_SCRIPTS {
                    return Err("page_script_limit");
                }
                scripts += 1;
                let source = if html {
                    attr(ns!(), "src")
                } else {
                    attr(ns!(), "href").or_else(|| attr(ns!(xlink), "href"))
                };
                match source {
                    Some(raw) => {
                        let address = base.as_ref().unwrap_or(document);
                        if raw.trim_matches(html_space).is_empty() {
                            result.invalid += 1;
                        } else if let Ok(url) = address.join(raw) {
                            if base.is_some() && document.join(raw).ok().as_ref() != Some(&url) {
                                base_dependent += 1;
                            }
                            *result.external.entry(url).or_default() += 1;
                        } else {
                            result.invalid += 1;
                        }
                    }
                    None => {
                        let eligible = html && !in_template;
                        inline_position += usize::from(eligible);
                        if eligible
                            && let Some(bound) = &binding
                            && inline_position == bound.position()
                            && attrs.len() == 1
                            && attr(ns!(), "nonce") == Some(bound.value)
                        {
                            candidate = Some(node.clone());
                        } else {
                            *result.inline.entry(inline_digest(&node)).or_default() += 1;
                        }
                    }
                }
            }
            contents = template_contents.borrow().clone();
        }
        pending.extend(
            node.children
                .borrow()
                .iter()
                .rev()
                .map(|child| (child.clone(), depth + 1, in_template, child_in_select)),
        );
        // Declarative shadow roots run their scripts, and approved code can
        // clone any template, so template contents are inventoried in place.
        if let Some(contents) = contents {
            pending.push((contents, depth + 1, true, false));
        }
    }
    if base_policy {
        result.invalid += base_dependent;
    }
    // A later meta policy or conflicting nonce invalidates even an earlier
    // candidate. On failure retain its raw digest and report the missing approval.
    if let Some(node) = candidate {
        if let Some(bound) = binding
            && let [child] = node.children.borrow().as_slice()
            && let NodeData::Text { contents } = &child.data
            && bound.matches(&contents.borrow())
        {
            result.nonce_matched = true;
        } else {
            *result.inline.entry(inline_digest(&node)).or_default() += 1;
        }
        if Instant::now() >= deadline {
            return Err("deadline_exceeded");
        }
    }
    Ok(result)
}

// As in Content Security Policy, event handler attributes and javascript: URLs
// are inline script. URL parsing removes ASCII tab and newline anywhere.
fn is_inline_script(attr: &Attribute) -> bool {
    attr.name
        .local
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("on"))
        || attr
            .value
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect::<String>()
            .to_ascii_lowercase()
            .contains("javascript:")
}

fn validate_charset(
    charset: Option<&str>,
    equiv: Option<&str>,
    content: Option<&str>,
) -> Result<()> {
    if charset.is_some_and(|label| !is_utf8_label(label.trim_matches(html_space))) {
        return Err("page_charset");
    }
    if equiv.is_some_and(|value| value.eq_ignore_ascii_case("content-type"))
        && let Some(content) = content
    {
        // Reject non-UTF-8 or ambiguous pragma encoding declarations.
        let content = content.to_ascii_lowercase();
        if let Some((_, tail)) = content.split_once("charset") {
            let label = tail
                .trim_start_matches(html_space)
                .strip_prefix('=')
                .ok_or("page_charset")?;
            let label = label.trim_matches(html_space).trim_matches(['\'', '"']);
            if !is_utf8_label(label) {
                return Err("page_charset");
            }
        }
    }
    Ok(())
}

fn inline_digest(node: &Handle) -> String {
    let mut hash = Sha256::new();
    for child in node.children.borrow().iter() {
        if let NodeData::Text { contents } = &child.data {
            hash.update(contents.borrow().as_bytes());
        }
    }
    hex::encode(hash.finalize())
}

fn html_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::edge::MAX_PAGE_BODY;
    use crate::edge::sha256;
    use crate::input::https;

    fn inventory(text: &str, document: &Url) -> Result<Inventory> {
        super::inventory(
            text,
            document,
            Instant::now() + Duration::from_secs(2),
            false,
            None,
        )
    }

    #[test]
    fn bom_at_feed_boundaries_is_text() -> Result<()> {
        let url = https("https://example.test/")?;
        for (start, end) in [
            ("<st", "yle><img src=x onerror=x></style>"),
            ("<!-", "- ><script>x</script>-->"),
        ] {
            let prefix = "<!doctype html><body>";
            let text = format!(
                "{prefix}{}{start}\u{feff}{end}",
                " ".repeat(PARSE_CHUNK - prefix.len() - start.len())
            );
            assert_eq!(text.find('\u{feff}'), Some(PARSE_CHUNK));
            assert_eq!(inventory(&text, &url).err(), Some("page_malformed_html"));
        }
        let dom = parse_tree(
            "<!doctype html><body><script>x</script>\u{feff}",
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
        )?;
        let mut pending = vec![dom.document.clone()];
        let mut found = false;
        while let Some(node) = pending.pop() {
            if let NodeData::Text { contents } = &node.data {
                found |= contents.borrow().as_ref() == "\u{feff}";
            }
            pending.extend(node.children.borrow().iter().cloned());
        }
        assert!(found);
        Ok(())
    }

    #[test]
    fn inventory_is_chunk_invariant() -> Result<()> {
        let url = https("https://example.test/")?;
        for fragment in [
            "é😀\r\n&amp;<script>x</script>\u{feff}",
            "<!--é--><script>x</script>",
            "<svg><script><![CDATA[é<x>]]></script></svg>",
            "<st\u{feff}yle><img src=x onerror=x></style>",
            "<!-\u{feff}- ><script>x</script>-->",
        ] {
            for offset in 0..16 {
                let text = format!("<!doctype html><body>{}{fragment}", " ".repeat(offset));
                let deadline = Instant::now() + Duration::from_secs(2);
                let expected = inventory_with_chunk(&text, &url, deadline, text.len(), false);
                for size in [4, 5, 7, 64] {
                    assert_eq!(
                        inventory_with_chunk(&text, &url, deadline, size, false),
                        expected,
                        "offset {offset}, chunk {size}, {fragment}"
                    );
                }
            }
        }
        // A caller's undersized chunk must still advance over a four-byte scalar.
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(inventory_with_chunk("😀", &url, deadline, 1, false).is_ok());
        Ok(())
    }

    #[test]
    fn unparseable_base_is_drift_and_still_first() -> Result<()> {
        let url = https("https://example.test/")?;
        for (base, invalid) in [("///other.test/", 2), ("data:text/plain,x", 1)] {
            let result = inventory(
                &format!(
                    "<!doctype html><base href=\"{base}\"><base href=https://later.test/><script src=app.js></script>"
                ),
                &url,
            )?;
            assert_eq!(result.invalid, invalid);
            assert_eq!(
                result.external,
                BTreeMap::from([(url.join("app.js").map_err(|_| "test_url")?, 1)])
            );
        }
        Ok(())
    }

    #[test]
    fn later_document_bases_are_drift_without_changing_resolution() -> Result<()> {
        let url = https("https://example.test/")?;
        for cell in [
            "",
            "<svg><desc><template></template></desc></svg>",
            "<svg><foreignObject><table></table></foreignObject></svg>",
            "<math><mi><template></template></mi></math>",
        ] {
            let text = format!(
                "<!doctype html><title>t</title><table><tr><td><base href=/>{cell}</td></tr><tr><td><base href=http://other.test/><script src=/assets/app.js></script></td></tr></table>"
            );
            let result = inventory(&text, &url)?;
            assert_eq!(result.invalid, 1, "{cell}");
            assert_eq!(
                result.external,
                BTreeMap::from([(url.join("/assets/app.js").map_err(|_| "test_url")?, 1)])
            );
        }
        for (text, invalid) in [
            (
                "<!doctype html><base href=/><base href=https://other.test/><script src=/assets/app.js></script>",
                1,
            ),
            (
                "<!doctype html><base href=/><template><base href=https://other.test/></template><script src=/assets/app.js></script>",
                0,
            ),
            (
                "<!doctype html><base href=/><script src=/assets/app.js></script>",
                0,
            ),
        ] {
            let result = inventory(text, &url)?;
            assert_eq!(result.invalid, invalid);
            assert_eq!(
                result.external,
                BTreeMap::from([(url.join("/assets/app.js").map_err(|_| "test_url")?, 1)])
            );
        }
        Ok(())
    }

    fn cloning_markup(rounds: usize, attrs: &str, tag: &str) -> String {
        format!(
            "{}<b{attrs}>{}</b>",
            format!("<{tag}>").repeat(rounds),
            format!("<template><td></template></b></{tag}>x").repeat(rounds)
        )
    }

    #[test]
    fn error_free_formatting_clones_share_the_attribute_budget() -> Result<()> {
        let attrs: String = (0..MAX_ELEMENT_ATTRIBUTES)
            .map(|i| format!(" a{i}"))
            .collect();
        let group = cloning_markup(120, &attrs, "marquee");
        let text = format!("<!doctype html>{group}");
        let sink = BoundedDom::<RcDom>::default();
        let state = sink.state.clone();
        let dom = parse_into_tree(
            &text,
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
            sink,
        )?;
        assert_eq!(
            state.retained_attributes.get(),
            121 * MAX_ELEMENT_ATTRIBUTES
        );
        assert_eq!(
            retained_tree_counts(&dom.document).1,
            state.retained_attributes.get()
        );
        assert_eq!(
            walk_tree(
                dom,
                &https("https://example.test/")?,
                Instant::now() + Duration::from_secs(2),
                false,
                None
            )?,
            Inventory::default()
        );
        let sink = BoundedDom::<RcDom>::default();
        let root = sink.get_document();
        let state = sink.state.clone();
        // Two source attributes on each outer element make the attribute budget
        // reachable before the node budget, without changing the cloning shape.
        let amplified = group.replace("<marquee>", "<marquee m n>");
        let attributes_per_group = 121 * MAX_ELEMENT_ATTRIBUTES + 120 * 2;
        assert_eq!(
            parse_into_tree(
                &format!(
                    "<!doctype html>{}",
                    amplified.repeat(MAX_ATTRIBUTES / attributes_per_group + 1)
                ),
                Instant::now() + Duration::from_secs(2),
                PARSE_CHUNK,
                sink
            )
            .err(),
            Some("page_tree_limit")
        );
        assert!(!state.malformed.get());
        assert!(state.retained_attributes.get() > MAX_ATTRIBUTES - MAX_ELEMENT_ATTRIBUTES);
        assert!(state.retained_attributes.get() <= MAX_ATTRIBUTES);
        assert!(retained_tree_counts(&root).1 <= MAX_ATTRIBUTES);
        Ok(())
    }

    #[test]
    fn base_policy_marks_only_dependent_sources() -> Result<()> {
        let url = https("https://example.test/")?;
        for (policy, invalid) in [
            (
                "<meta http-equiv=' Content-Security-Policy ' content=\"BASE-URI 'none'\">",
                1,
            ),
            (
                "<template><meta http-equiv=content-security-policy content=\"base-uri 'none'\"></template>",
                0,
            ),
            (
                "<meta http-equiv=content-security-policy-report-only content=\"base-uri 'none'\">",
                0,
            ),
            (
                "<meta http-equiv=content-security-policy content=\"script-src 'self'\">",
                0,
            ),
        ] {
            let result = inventory(
                &format!(
                    "<!doctype html>{policy}<script src=before.js></script><base href=https://cdn.test/><script src=lib.js></script><script src=https://example.test/absolute.js></script>"
                ),
                &url,
            )?;
            assert_eq!(result.invalid, invalid, "{policy}");
            assert_eq!(
                result.external,
                BTreeMap::from([
                    (https("https://example.test/before.js")?, 1),
                    (https("https://cdn.test/lib.js")?, 1),
                    (https("https://example.test/absolute.js")?, 1),
                ])
            );
        }
        for base in ["/", "data:text/plain,x", "javascript:x"] {
            let result = super::inventory(
                &format!("<!doctype html><base href='{base}'><script src=lib.js></script>"),
                &url,
                Instant::now() + Duration::from_secs(2),
                true,
                None,
            )?;
            assert_eq!(result.invalid, 0);
        }
        // A page-relative resolution can fail even though the base-relative one succeeds.
        let result = super::inventory(
            "<!doctype html><base href=https://cdn.test/><script src=lib.js></script>",
            &Url::parse("data:text/html,x").map_err(|_| "test_url")?,
            Instant::now() + Duration::from_secs(2),
            true,
            None,
        )?;
        assert_eq!(result.invalid, 1);
        Ok(())
    }

    fn hostile_body(formatting: &str) -> String {
        let mut body = format!("<!doctype html><p>{formatting}");
        while body.len() + 4 <= MAX_PAGE_BODY {
            body.push_str("<p>x");
        }
        body.push_str(&" ".repeat(MAX_PAGE_BODY - body.len()));
        body
    }

    #[test]
    fn hostile_tree_is_bounded_during_parsing() -> Result<()> {
        let repeated = "<b><big><code><em><font><i><s><small><strike><strong><tt><u>".repeat(3);
        let mut distinct: String = (0..2000).map(|index| format!("<b a={index}>")).collect();
        // Start reconstruction at a feed boundary to exercise the cap within one chunk.
        let prefix_len = "<!doctype html><p>".len() + distinct.len();
        distinct.push_str(&" ".repeat((PARSE_CHUNK - prefix_len % PARSE_CHUNK) % PARSE_CHUNK));
        for (formatting, expected) in [
            (repeated, "page_malformed_html"),
            (distinct, "page_tree_limit"),
        ] {
            let text = hostile_body(&formatting);
            assert_eq!(text.len(), MAX_PAGE_BODY);
            let sink = BoundedDom::<RcDom>::default();
            let state = sink.state.clone();
            let result = parse_into_tree(
                &text,
                Instant::now() + Duration::from_secs(2),
                PARSE_CHUNK,
                sink,
            );
            assert_eq!(result.err(), Some(expected));
            assert!(state.retained_created.get() <= 140);
            assert_eq!(
                state.retained_attributes.get(),
                if expected == "page_tree_limit" {
                    MAX_TREE_DEPTH - 2
                } else {
                    0
                }
            );
            assert!(state.peak_feed_creations.get() <= MAX_FEED_CREATIONS);
        }
        Ok(())
    }

    #[test]
    fn tree_node_boundary_and_mathml_integration() -> Result<()> {
        let url = https("https://example.test/")?;
        // Document, doctype and the implicit html/head/body take five nodes.
        let maximum = format!("<!doctype html>{}", "<br>".repeat(MAX_NODES - 5));
        assert!(inventory(&maximum, &url).is_ok());
        assert_eq!(
            inventory(&format!("{maximum}<br>"), &url).err(),
            Some("page_tree_limit")
        );
        let result = inventory(
            "<!doctype html><math><annotation-xml encoding=text/html><script>x</script></annotation-xml></math>",
            &url,
        )?;
        assert_eq!(result.inline, BTreeMap::from([(sha256(b"x"), 1)]));
        Ok(())
    }

    #[test]
    fn select_content_requires_cross_browser_inventory() -> Result<()> {
        let url = https("https://example.test/")?;
        for text in [
            "<select><title><script>x</script></title></select>",
            "<select><style><script>x</script></style></select>",
            "<select><option><b>x</b></option></select>",
            "<select><div>x</div></select>",
            "<select><svg><script>x</script></svg></select>",
            "<select><button><selectedcontent></selectedcontent></button><option>x</option></select>",
            "<template><select><title>x</title></select></template>",
        ] {
            assert_eq!(
                inventory(&format!("<!doctype html>{text}"), &url).err(),
                Some("page_malformed_html"),
                "{text}"
            );
        }
        let result = inventory(
            "<!doctype html><select><option>a</option><optgroup><option>b</option></optgroup><hr><script>x</script><template><div><title>t</title></div></template></select><title>after</title>",
            &url,
        )?;
        assert_eq!(result.inline, BTreeMap::from([(sha256(b"x"), 1)]));
        Ok(())
    }

    #[test]
    fn sink_stops_mutating_at_the_creation_limit() {
        let sink = BoundedDom::<RcDom>::default();
        let document = sink.get_document();
        for _ in 0..MAX_NODES - 1 {
            let comment = sink.create_comment(StrTendril::from_slice("x"));
            sink.append(&document, NodeOrText::AppendNode(comment));
        }
        assert!(!sink.state.limited.get());
        let detached = sink.create_comment(StrTendril::from_slice("extra"));
        assert!(sink.state.limited.get());
        sink.append(&document, NodeOrText::AppendNode(detached.clone()));
        // Forwarding this mutation on a detached node would panic in RcDom.
        sink.append_before_sibling(
            &detached,
            NodeOrText::AppendText(StrTendril::from_slice("x")),
        );
        assert_eq!(document.children.borrow().len(), MAX_NODES - 1);
        assert_eq!(sink.state.retained_created.get(), MAX_NODES);
    }

    fn attributes(count: usize) -> Vec<Attribute> {
        (0..count)
            .map(|index| Attribute {
                name: QualName::new(None, ns!(), format!("a{index}").into()),
                value: "x".into(),
            })
            .collect()
    }

    fn element(name: &str) -> QualName {
        QualName::new(None, ns!(html), name.into())
    }

    #[test]
    fn attribute_budgets_accept_the_limit_and_reject_the_next() -> Result<()> {
        let url = https("https://example.test/")?;
        let attrs = |count| (0..count).map(|i| format!(" a{i}=x")).collect::<String>();
        let exact = format!("<!doctype html><p{}></p>", attrs(MAX_ELEMENT_ATTRIBUTES));
        assert!(inventory(&exact, &url).is_ok());
        assert_eq!(
            inventory(
                &format!(
                    "<!doctype html><p{}></p>",
                    attrs(MAX_ELEMENT_ATTRIBUTES + 1)
                ),
                &url
            )
            .err(),
            Some("page_tree_limit")
        );
        // Source bytes alone cannot reach the document budget. Exercise the
        // exact boundary at the sink, where formatting copies also arrive.
        let sink = BoundedDom::<RcDom>::default();
        let root = sink.get_document();
        for _ in 0..MAX_ATTRIBUTES / MAX_ELEMENT_ATTRIBUTES {
            let node = sink.create_element(
                element("p"),
                attributes(MAX_ELEMENT_ATTRIBUTES),
                ElementFlags::default(),
            );
            sink.append(&root, NodeOrText::AppendNode(node));
        }
        assert_eq!(sink.state.outcome(), Ok(()));
        assert_eq!(sink.state.retained_attributes.get(), MAX_ATTRIBUTES);
        assert_eq!(retained_tree_counts(&root).1, MAX_ATTRIBUTES);
        let rejected = sink.create_element(element("p"), attributes(1), ElementFlags::default());
        sink.append(&root, NodeOrText::AppendNode(rejected));
        assert_eq!(sink.state.outcome(), Err("page_tree_limit"));
        assert_eq!(sink.state.retained_attributes.get(), MAX_ATTRIBUTES);
        assert_eq!(retained_tree_counts(&root).1, MAX_ATTRIBUTES);

        let sink = BoundedDom::<RcDom>::default();
        let node = sink.create_element(
            element("html"),
            attributes(MAX_ELEMENT_ATTRIBUTES - 1),
            ElementFlags::default(),
        );
        let last = Attribute {
            name: QualName::new(None, ns!(), "last".into()),
            value: "x".into(),
        };
        sink.add_attrs_if_missing(&node, vec![last.clone()]);
        assert_eq!(sink.state.retained_attributes.get(), MAX_ELEMENT_ATTRIBUTES);
        sink.add_attrs_if_missing(&node, vec![last]);
        assert_eq!(sink.state.retained_attributes.get(), MAX_ELEMENT_ATTRIBUTES);
        sink.add_attrs_if_missing(
            &node,
            vec![Attribute {
                name: QualName::new(None, ns!(), "extra".into()),
                value: "x".into(),
            }],
        );
        assert_eq!(sink.state.outcome(), Err("page_tree_limit"));
        assert_eq!(sink.state.retained_attributes.get(), MAX_ELEMENT_ATTRIBUTES);
        Ok(())
    }

    #[test]
    fn ordinary_source_attributes_remain_accepted() -> Result<()> {
        let text = format!(
            "<!doctype html>{}{}<script>x</script>",
            "<br a b c>".repeat(2_290),
            "<br a b>".repeat(7_752 - 2_290)
        );
        let sink = BoundedDom::<RcDom>::default();
        let state = sink.state.clone();
        let dom = parse_into_tree(
            &text,
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
            sink,
        )?;
        assert_eq!(state.retained_attributes.get(), 17_794);
        assert_eq!(retained_tree_counts(&dom.document).1, 17_794);
        assert_eq!(
            walk_tree(
                dom,
                &https("https://example.test/")?,
                Instant::now() + Duration::from_secs(2),
                false,
                None
            )?,
            Inventory {
                inline: BTreeMap::from([(sha256(b"x"), 1)]),
                ..Inventory::default()
            }
        );
        Ok(())
    }

    #[test]
    fn dense_source_attributes_stay_below_document_budget() -> Result<()> {
        let text = resource_probe_body("dense_source");
        assert_eq!(text.len(), MAX_PAGE_BODY);
        let sink = BoundedDom::<RcDom>::default();
        let state = sink.state.clone();
        let dom = parse_into_tree(
            &text,
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
            sink,
        )?;
        assert_eq!(state.retained_attributes.get(), 255_943);
        assert_eq!(retained_tree_counts(&dom.document).1, 255_943);
        assert_eq!(
            walk_tree(
                dom,
                &https("https://example.test/")?,
                Instant::now() + Duration::from_secs(2),
                false,
                None
            )?,
            Inventory::default()
        );
        Ok(())
    }

    #[test]
    fn depth_is_bounded_before_retaining_descendants() -> Result<()> {
        let url = https("https://example.test/")?;
        for (prefix, levels) in [
            ("<body>", MAX_TREE_DEPTH - 2),
            ("<body><template>", MAX_TREE_DEPTH - 4),
        ] {
            let suffix = if prefix.contains("template") {
                "</template>"
            } else {
                ""
            };
            let text = |count| {
                format!(
                    "<!doctype html>{prefix}{}{}</div>{suffix}",
                    "<div>".repeat(count),
                    "</div>".repeat(count - 1)
                )
            };
            assert!(inventory(&text(levels), &url).is_ok());
            assert_eq!(
                parse_tree(
                    &text(levels + 1),
                    Instant::now() + Duration::from_secs(2),
                    PARSE_CHUNK
                )
                .err(),
                Some("page_tree_limit")
            );
            assert_eq!(
                inventory(&text(levels + 1), &url).err(),
                Some("page_tree_limit")
            );
        }
        Ok(())
    }

    #[test]
    fn cached_depths_follow_moves_and_detaches() {
        let sink = BoundedDom::<RcDom>::default();
        let document = sink.get_document();
        let shallow = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
        let child = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
        let grandchild = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
        sink.append(&document, NodeOrText::AppendNode(shallow.clone()));
        sink.append(&shallow, NodeOrText::AppendNode(child.clone()));
        sink.append(&child, NodeOrText::AppendNode(grandchild.clone()));
        let mut deep = document;
        for _ in 0..MAX_TREE_DEPTH - 3 {
            let node = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
            sink.append(&deep, NodeOrText::AppendNode(node.clone()));
            deep = node;
        }
        sink.reparent_children(&shallow, &deep);
        assert_eq!(sink.depth(&child), MAX_TREE_DEPTH - 2);
        assert_eq!(sink.depth(&grandchild), MAX_TREE_DEPTH - 1);
        sink.remove_from_parent(&child);
        assert_eq!(sink.depth(&child), 0);
        assert_eq!(sink.depth(&grandchild), 1);
        sink.append(&deep, NodeOrText::AppendNode(child));
        let leaf = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
        sink.append(&grandchild, NodeOrText::AppendNode(leaf.clone()));
        assert_eq!(sink.depth(&leaf), MAX_TREE_DEPTH);
        let rejected = sink.create_comment("extra".into());
        sink.append(&leaf, NodeOrText::AppendNode(rejected));
        assert_eq!(sink.state.outcome(), Err("page_tree_limit"));
        assert!(leaf.children.borrow().is_empty());
    }

    fn retained_tree_counts(root: &Handle) -> (usize, usize) {
        let mut pending = vec![root.clone()];
        let mut nodes = 0;
        let mut attributes = 0;
        while let Some(node) = pending.pop() {
            nodes += 1;
            assert!(nodes <= MAX_NODES);
            pending.extend(node.children.borrow().iter().cloned());
            if let NodeData::Element {
                attrs,
                template_contents,
                ..
            } = &node.data
            {
                attributes += attrs.borrow().len();
                assert!(attributes <= MAX_ATTRIBUTES);
                if let Some(contents) = template_contents.borrow().as_ref() {
                    pending.push(contents.clone());
                }
            }
        }
        (nodes, attributes)
    }

    #[test]
    fn text_nodes_share_the_creation_budget() -> Result<()> {
        let maximum = format!("<!doctype html>{}x", "x<br>".repeat((MAX_NODES - 5) / 2));
        let dom = parse_tree(
            &maximum,
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
        )?;
        assert_eq!(retained_tree_counts(&dom.document), (MAX_NODES, 0));
        let sink = BoundedDom::<RcDom>::default();
        let root = sink.get_document();
        let state = sink.state.clone();
        assert_eq!(
            parse_into_tree(
                &format!("{maximum}<br>"),
                Instant::now() + Duration::from_secs(2),
                PARSE_CHUNK,
                sink
            )
            .err(),
            Some("page_tree_limit")
        );
        assert_eq!(state.retained_created.get(), MAX_NODES);
        assert_eq!(retained_tree_counts(&root), (MAX_NODES, 0));
        Ok(())
    }

    #[test]
    fn expired_parse_deadline_does_not_feed_or_finish() {
        for text in ["<!doctype html><script>x</script>", ""] {
            let sink = BoundedDom::<RcDom>::default();
            let state = sink.state.clone();
            assert_eq!(
                parse_into_tree(
                    text,
                    Instant::now() - Duration::from_secs(1),
                    PARSE_CHUNK,
                    sink
                )
                .err(),
                Some("deadline_exceeded")
            );
            assert_eq!(state.feeds.get(), 0);
            assert_eq!(state.finishes.get(), 0);
            assert_eq!(state.retained_created.get(), 1);
        }
    }

    #[test]
    fn expired_walk_deadline_rejects_an_already_parsed_tree() -> Result<()> {
        let dom = parse_tree(
            "<!doctype html><script>x</script>",
            Instant::now() + Duration::from_secs(2),
            PARSE_CHUNK,
        )?;
        assert_eq!(
            walk_tree(
                dom,
                &https("https://example.test/")?,
                Instant::now() - Duration::from_secs(1),
                false,
                None
            )
            .err(),
            Some("deadline_exceeded")
        );
        Ok(())
    }

    #[test]
    fn malformed_latch_cannot_be_cleared_by_a_recoverable_error() -> Result<()> {
        let url = https("https://example.test/")?;
        assert_eq!(
            inventory("<!-x-><script>x</script>", &url).err(),
            Some("page_malformed_html")
        );
        let sink = BoundedDom::<RcDom>::default();
        sink.parse_error(Cow::Borrowed("fatal"));
        sink.parse_error(Cow::Borrowed(
            "Unexpected token x in insertion mode Initial",
        ));
        assert_eq!(sink.state.outcome(), Err("page_malformed_html"));
        assert!(sink.dom.errors.borrow().is_empty());
        Ok(())
    }

    #[test]
    fn buffered_input_and_per_feed_creations_are_bounded() -> Result<()> {
        assert_eq!(PARSE_CHUNK, MAX_FEED_CREATIONS / (2 * MAX_TREE_DEPTH));
        for case in ["A", "B", "D", "E", "reconstruction"] {
            let sink = BoundedDom::<RcDom>::default();
            let root = sink.get_document();
            let state = sink.state.clone();
            let code = if case == "reconstruction" {
                "page_malformed_html"
            } else {
                "page_tree_limit"
            };
            assert_eq!(
                parse_into_tree(
                    &resource_probe_body(case),
                    Instant::now() + Duration::from_secs(2),
                    PARSE_CHUNK,
                    sink
                )
                .err(),
                Some(code),
                "{case}"
            );
            assert!(state.retained_created.get() <= MAX_NODES, "{case}");
            assert!(state.retained_attributes.get() <= MAX_ATTRIBUTES, "{case}");
            assert!(
                state.peak_feed_creations.get() <= MAX_FEED_CREATIONS,
                "{case}"
            );
            let (nodes, attributes) = retained_tree_counts(&root);
            assert!(nodes <= state.retained_created.get());
            assert!(attributes <= state.retained_attributes.get());
            if case == "reconstruction" {
                assert_eq!(state.retained_created.get(), 132);
                assert_eq!(state.retained_attributes.get(), 8_000);
                assert!(state.peak_feed_creations.get() >= 4_000);
            }
            if case == "A" {
                assert_eq!(state.retained_created.get(), 6);
                assert_eq!(state.retained_attributes.get(), 0);
            }
        }
        let text = format!(
            "<!doctype html><p a=\"{}\"></p>",
            "x".repeat(MAX_PAGE_BODY - 30)
        );
        let sink = BoundedDom::<RcDom>::default();
        let state = sink.state.clone();
        assert_eq!(
            parse_into_tree(
                &text,
                Instant::now() + Duration::from_secs(2),
                PARSE_CHUNK,
                sink
            )
            .err(),
            Some("page_tree_limit")
        );
        assert_eq!(state.retained_attributes.get(), 0);
        assert!(state.feeds.get() <= MAX_BUFFERED_INPUT / PARSE_CHUNK + 2);
        let script = "x".repeat(100_000);
        assert_eq!(
            inventory(
                &format!("<!doctype html><script>{script}</script>"),
                &https("https://example.test/")?
            )?
            .inline,
            BTreeMap::from([(sha256(script.as_bytes()), 1)])
        );
        Ok(())
    }

    #[derive(Default)]
    struct ObservedDom {
        dom: RcDom,
        mutations: Rc<RefCell<Vec<&'static str>>>,
    }

    macro_rules! observe_mutation {
        ($method:ident($($argument:ident: $kind:ty),* $(,)?) -> $output:ty) => {
            fn $method(&self, $($argument: $kind),*) -> $output {
                self.mutations.borrow_mut().push(stringify!($method));
                self.dom.$method($($argument),*)
            }
        };
    }

    impl TreeSink for ObservedDom {
        type Handle = Handle;
        type Output = Self;
        type ElemName<'a> = html5ever::ExpandedName<'a>;

        fn finish(self) -> Self {
            self
        }
        fn parse_error(&self, msg: Cow<'static, str>) {
            self.dom.parse_error(msg);
        }
        fn get_document(&self) -> Handle {
            self.dom.get_document()
        }
        fn elem_name<'a>(&'a self, target: &'a Handle) -> Self::ElemName<'a> {
            self.dom.elem_name(target)
        }
        fn create_element(
            &self,
            name: QualName,
            attrs: Vec<Attribute>,
            flags: ElementFlags,
        ) -> Handle {
            self.dom.create_element(name, attrs, flags)
        }
        fn create_comment(&self, text: StrTendril) -> Handle {
            self.dom.create_comment(text)
        }
        fn create_pi(&self, target: StrTendril, data: StrTendril) -> Handle {
            self.dom.create_pi(target, data)
        }
        fn get_template_contents(&self, target: &Handle) -> Handle {
            self.dom.get_template_contents(target)
        }
        fn same_node(&self, x: &Handle, y: &Handle) -> bool {
            self.dom.same_node(x, y)
        }
        fn is_mathml_annotation_xml_integration_point(&self, node: &Handle) -> bool {
            self.dom.is_mathml_annotation_xml_integration_point(node)
        }
        fn allow_declarative_shadow_roots(&self, parent: &Handle) -> bool {
            self.dom.allow_declarative_shadow_roots(parent)
        }

        observe_mutation!(append(parent: &Handle, child: NodeOrText<Handle>) -> ());
        observe_mutation!(
            append_based_on_parent_node(
                element: &Handle,
                prev: &Handle,
                child: NodeOrText<Handle>,
            ) -> ()
        );
        observe_mutation!(
            append_doctype_to_document(
                name: StrTendril,
                public_id: StrTendril,
                system_id: StrTendril,
            ) -> ()
        );
        observe_mutation!(mark_script_already_started(node: &Handle) -> ());
        observe_mutation!(pop(node: &Handle) -> ());
        observe_mutation!(set_quirks_mode(mode: QuirksMode) -> ());
        observe_mutation!(append_before_sibling(sibling: &Handle, child: NodeOrText<Handle>) -> ());
        observe_mutation!(add_attrs_if_missing(target: &Handle, attrs: Vec<Attribute>) -> ());
        observe_mutation!(
            associate_with_form(
                target: &Handle,
                form: &Handle,
                nodes: (&Handle, Option<&Handle>),
            ) -> ()
        );
        observe_mutation!(remove_from_parent(target: &Handle) -> ());
        observe_mutation!(reparent_children(node: &Handle, parent: &Handle) -> ());
        observe_mutation!(set_current_line(line: u64) -> ());
        observe_mutation!(
            attach_declarative_shadow(
                location: &Handle,
                template: &Handle,
                attrs: &[Attribute],
            ) -> bool
        );
        observe_mutation!(maybe_clone_an_option_into_selectedcontent(option: &Handle) -> ());
    }

    #[test]
    fn every_mutation_stops_after_each_failure_latch() {
        for latch in ["limited", "malformed", "expired"] {
            let sink = BoundedDom::<ObservedDom>::default();
            let document = sink.get_document();
            let parent = sink.create_element(element("div"), Vec::new(), ElementFlags::default());
            let other =
                sink.create_element(element("section"), Vec::new(), ElementFlags::default());
            let option =
                sink.create_element(element("option"), Vec::new(), ElementFlags::default());
            let template = sink.create_element(element("template"), Vec::new(), {
                let mut flags = ElementFlags::default();
                flags.template = true;
                flags
            });
            let added = sink.create_comment("x".into());
            sink.append(&document, NodeOrText::AppendNode(parent.clone()));
            sink.append(&document, NodeOrText::AppendNode(other.clone()));
            sink.append(&parent, NodeOrText::AppendNode(option.clone()));
            sink.dom.mutations.borrow_mut().clear();
            let nodes = sink.state.retained_created.get();
            let attrs = sink.state.retained_attributes.get();
            match latch {
                "limited" => sink.state.limited.set(true),
                "malformed" => sink.state.malformed.set(true),
                _ => sink
                    .state
                    .deadline
                    .set(Some(Instant::now() - Duration::from_secs(1))),
            }
            sink.append(&parent, NodeOrText::AppendNode(added.clone()));
            sink.append_based_on_parent_node(
                &option,
                &other,
                NodeOrText::AppendNode(added.clone()),
            );
            sink.append_doctype_to_document("x".into(), "".into(), "".into());
            sink.mark_script_already_started(&option);
            sink.pop(&option);
            sink.set_quirks_mode(QuirksMode::Quirks);
            sink.append_before_sibling(&option, NodeOrText::AppendNode(added));
            sink.add_attrs_if_missing(&option, attributes(1));
            sink.associate_with_form(&option, &other, (&parent, Some(&other)));
            sink.remove_from_parent(&option);
            sink.reparent_children(&parent, &other);
            sink.set_current_line(99);
            assert!(!sink.attach_declarative_shadow(&parent, &template, &[]));
            sink.maybe_clone_an_option_into_selectedcontent(&option);
            let rejected =
                sink.create_element(element("p"), attributes(64), ElementFlags::default());
            if let NodeData::Element { attrs, .. } = &rejected.data {
                assert!(attrs.borrow().is_empty());
            }
            sink.create_comment("ignored".into());
            sink.create_pi("ignored".into(), "ignored".into());
            assert!(
                sink.dom.mutations.borrow().is_empty(),
                "{latch}: {:?}",
                sink.dom.mutations.borrow()
            );
            assert_eq!(sink.state.retained_created.get(), nodes);
            assert_eq!(sink.state.retained_attributes.get(), attrs);
            assert_eq!(document.children.borrow().len(), 2);
            assert_eq!(parent.children.borrow().len(), 1);
            assert!(other.children.borrow().is_empty());
            assert_eq!(sink.dom.dom.quirks_mode.get(), QuirksMode::NoQuirks);
        }
    }

    #[test]
    fn selectedcontent_hook_is_disabled_before_failure_too() {
        let sink = BoundedDom::<ObservedDom>::default();
        let option = sink.create_element(element("option"), Vec::new(), ElementFlags::default());
        sink.maybe_clone_an_option_into_selectedcontent(&option);
        assert!(sink.dom.mutations.borrow().is_empty());
    }

    #[test]
    fn large_select_keeps_the_same_inventory() -> Result<()> {
        assert_eq!(
            inventory(&resource_probe_body("C"), &https("https://example.test/")?)?,
            Inventory::default()
        );
        Ok(())
    }

    #[test]
    fn html5_resolution_namespaces_and_inert_content() -> Result<()> {
        let html = r#"<title>test</title><script src=a.js></script>
            <base href="../bundle/"><base href="https://unused.test/">
            <script type=module src="x&amp;y.js"></script>
            <script type="application/ld+json">{"name":"Example"}</script>
            <noscript><script src=no.js></script><img src=x onerror="no()"></noscript>
            <a href="https://example.test/javascript">x</a>
            <svg><script href=svg.js xlink:href=no.js></script><script xlink:href=legacy.js></script>
            <script><![CDATA[const svg = "<x>";]]></script></svg>
            <script><!-- browser text --></script><script><!-- browser text --></script>"#;
        let url = https("https://example.test/path/page/")?;
        let result = inventory(html, &url)?;
        let external: Vec<_> = result.external.keys().map(Url::path).collect();
        assert_eq!(
            external,
            [
                "/path/bundle/legacy.js",
                "/path/bundle/svg.js",
                "/path/bundle/x&y.js",
                "/path/page/a.js"
            ]
        );
        assert_eq!(
            result.inline,
            BTreeMap::from([
                (sha256(b"<!-- browser text -->"), 2),
                (sha256(br#"{"name":"Example"}"#), 1),
                (sha256(b"const svg = \"<x>\";"), 1)
            ])
        );
        Ok(())
    }

    #[test]
    fn attribute_scripts_templates_and_embedded_documents() -> Result<()> {
        let url = https("https://example.test/")?;
        for (html, inline, embedded) in [
            (
                r#"<img src=x onerror="import('https://evil.test/d.js')">"#,
                1,
                0,
            ),
            (r#"<svg onload="alert(1)"></svg>"#, 1, 0),
            (r#"<body onload="alert(1)">"#, 1, 0),
            (
                r#"<details open ONTOGGLE="alert(1)"><summary>x</summary></details>"#,
                1,
                0,
            ),
            (r#"<a href="javascript:alert(1)">x</a>"#, 1, 0),
            (
                r#"<form action="javascript:alert(1)"><button formaction="javascript:alert(2)">x</button></form>"#,
                2,
                0,
            ),
            (
                r#"<svg><a><set attributeName="href" to="javascript:alert(1)"/><text>x</text></a></svg>"#,
                1,
                0,
            ),
            ("<template><script>alert(1)</script></template>", 1, 0),
            (
                r#"<div><template shadowrootmode="open"><img src=x onerror="alert(1)"></template></div>"#,
                1,
                0,
            ),
            (
                r#"<iframe srcdoc="<script src=https://evil.test/d.js></script>"></iframe>"#,
                0,
                1,
            ),
            (r#"<iframe src="javascript:alert(1)"></iframe>"#, 1, 1),
            (r#"<object data="https://evil.test/d.svg"></object>"#, 0, 1),
            (r#"<embed src="https://evil.test/d.svg">"#, 0, 1),
            (
                r#"<meta http-equiv=" Refresh " content="0;url=https://evil.test/">"#,
                0,
                1,
            ),
            (
                r#"<frameset><frame src="https://evil.test/"></frameset>"#,
                0,
                1,
            ),
        ] {
            let result = inventory(&format!("<!doctype html>{html}"), &url)?;
            let counts = (result.inline.values().sum::<usize>(), result.embedded);
            assert_eq!(counts, (inline, embedded), "{html}");
        }

        // Hashes cover the parsed value, and URL parsing ignores tabs.
        let result = inventory(r#"<a href=" JAVA&#x09;SCRIPT:x">x</a>"#, &url)?;
        assert_eq!(
            result.inline,
            BTreeMap::from([(sha256(b" JAVA\tSCRIPT:x"), 1)])
        );

        // Shadow root scripts count, and template contents set no base or encoding.
        let result = inventory(
            r#"<!doctype html><template><base href="https://other.test/"><meta charset=windows-1252></template>
            <script src=a.js></script><div><template shadowrootmode="open"><script src=b.js></script></template></div>"#,
            &url,
        )?;
        let external: Vec<_> = result.external.keys().map(Url::as_str).collect();
        assert_eq!(
            external,
            ["https://example.test/a.js", "https://example.test/b.js"]
        );

        // Attribute scripts share the per-page script limit.
        let limit = format!("<!doctype html>{}", "<i onclick=1></i>".repeat(MAX_SCRIPTS));
        assert!(inventory(&limit, &url).is_ok());
        assert_eq!(
            inventory(&format!("{limit}<script>1</script>"), &url).err(),
            Some("page_script_limit")
        );
        Ok(())
    }

    #[test]
    fn parse_failure_and_script_limit() -> Result<()> {
        let url = https("https://example.test/")?;
        assert_eq!(
            inventory("<!doctype html><script src=truncated.js>", &url).err(),
            Some("page_malformed_html")
        );
        let valid = format!(
            "<!doctype html>{}",
            "<script>1</script>".repeat(MAX_SCRIPTS)
        );
        assert!(inventory(&valid, &url).is_ok());
        assert_eq!(
            inventory(&format!("{valid}<script>1</script>"), &url).err(),
            Some("page_script_limit")
        );
        assert_eq!(
            inventory("<!doctype html><meta charset=windows-1252>", &url).err(),
            Some("page_charset")
        );
        Ok(())
    }

    fn resource_probe_body(case: &str) -> String {
        const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let attrs = |n: usize| {
            (0..n)
                .map(|i| {
                    format!(
                        " {}{}",
                        char::from(DIGITS[i / 36]),
                        char::from(DIGITS[i % 36])
                    )
                })
                .collect::<String>()
        };
        match case {
            "dense_source" => {
                // Every attribute costs two bytes; distinct printable one-byte
                // names avoid duplicates and keep each element below its cap.
                let names: String = (b'!'..=b'~')
                    .filter(|byte| {
                        !byte.is_ascii_uppercase()
                            && !matches!(byte, b'\"' | b'\'' | b'/' | b'<' | b'=' | b'>')
                    })
                    .map(char::from)
                    .collect();
                assert_eq!(names.len(), 62);
                let attrs: String = names.chars().map(|name| format!(" {name}")).collect();
                let tag = format!("<p{attrs}>");
                let mut body = String::from("<!doctype html>");
                body.push_str(&tag.repeat((MAX_PAGE_BODY - body.len()) / tag.len()));
                let remaining = MAX_PAGE_BODY - body.len();
                if remaining >= 3 {
                    body.push_str("<p");
                    body.push_str(&attrs[..2 * ((remaining - 3) / 2)]);
                    body.push('>');
                }
                body.push_str(&" ".repeat(MAX_PAGE_BODY - body.len()));
                body
            }
            "A" => {
                let names = [
                    "b", "big", "code", "em", "font", "i", "s", "small", "strike", "strong", "tt",
                    "u",
                ];
                let mut body = String::from("<!doctype html><p>");
                for i in 0..330 {
                    let mut attributes = attrs(499);
                    attributes.push_str(&format!(
                        " {}{}",
                        char::from(DIGITS[(500 + i) / 36]),
                        char::from(DIGITS[(500 + i) % 36])
                    ));
                    body.push_str(&format!("<{}{attributes}>", names[i % names.len()]));
                }
                body.push_str(&" ".repeat(498_048 - 128 - body.len()));
                body.push_str(&"<p>x".repeat(32));
                body
            }
            "B" => {
                let mut body = format!("<!doctype html><body>{}<table>x", "x<br>".repeat(23_990));
                body.push_str(&"\n".repeat(MAX_PAGE_BODY - 3 - body.len()));
                body.push_str("<x>");
                body
            }
            "C" => format!(
                "<!doctype html><select>{}</select>",
                "<option>x</option>".repeat(11_990)
            ),
            "D" => format!(
                "<!doctype html>{}{}        ",
                (0..23_000)
                    .map(|i| format!("<b a={i}>"))
                    .collect::<String>(),
                "</b>".repeat(23_000)
            ),
            "E" => {
                let mut body = String::from("<!doctype html><p");
                for i in 0..100_000 {
                    body.push_str(&format!(
                        " {}{}{}{}",
                        char::from(DIGITS[(i / 46656) % 36]),
                        char::from(DIGITS[(i / 1296) % 36]),
                        char::from(DIGITS[(i / 36) % 36]),
                        char::from(DIGITS[i % 36])
                    ));
                }
                body.push_str("></p> ");
                body
            }
            "reconstruction" => {
                let mut tags = String::new();
                for index in 0..125 {
                    tags.push_str(&format!(
                        "<b{} {}{}>",
                        attrs(63),
                        char::from(DIGITS[(64 + index) / 36]),
                        char::from(DIGITS[(64 + index) % 36])
                    ));
                }
                let prefix = "<!doctype html><body>";
                let pad = (128 - (prefix.len() + 3 + tags.len()) % 128) % 128;
                format!("{prefix}{}<p>{tags}{}", " ".repeat(pad), "<p>x".repeat(32))
            }
            _ => String::new(),
        }
    }
}
