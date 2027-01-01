use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Policy {
    pub max_age: u64,
    pub include_subdomains: bool,
}

// RFC 6797 §6.1 requires unique names and valid syntax even for unknown directives.
pub(super) fn parse(value: &[u8]) -> Option<Policy> {
    if value.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return None;
    }
    let value = value.to_ascii_lowercase();
    let mut rest = value.trim_ascii_start();
    let mut names = BTreeSet::new();
    let mut max_age = None;
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix(b";") {
            rest = tail.trim_ascii_start();
            continue;
        }
        let (name, tail) = token(rest)?;
        if !names.insert(name) {
            return None;
        }
        rest = tail.trim_ascii_start();
        let argument = if let Some(tail) = rest.strip_prefix(b"=") {
            let (argument, tail) = directive_value(tail.trim_ascii_start())?;
            rest = tail.trim_ascii_start();
            Some(argument)
        } else {
            None
        };
        if !rest.is_empty() && !rest.starts_with(b";") {
            return None;
        }
        match name {
            b"max-age" => {
                let digits = argument?;
                if !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                max_age = Some(std::str::from_utf8(&digits).ok()?.parse().ok()?);
            }
            b"includesubdomains" if argument.is_some() => return None,
            _ => {}
        }
    }
    Some(Policy {
        max_age: max_age?,
        include_subdomains: names.contains(b"includesubdomains".as_slice()),
    })
}

fn token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = input
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
        .count();
    (len > 0).then(|| input.split_at(len))
}

fn directive_value(input: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let Some(quoted) = input.strip_prefix(b"\"") else {
        let (word, rest) = token(input)?;
        return Some((word.to_vec(), rest));
    };
    // Semicolons inside a quoted string are data. Unescape before checking digits.
    let mut argument = Vec::new();
    let mut bytes = quoted.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'"' => return Some((argument, bytes.as_slice())),
            b'\\' => argument.push(*bytes.next()?),
            _ => argument.push(byte),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Policy, parse};

    #[test]
    fn reads_age_and_optional_subdomains_among_extensions() {
        for (value, max_age, include_subdomains) in [
            ("max-age=0", 0, false),
            ("max-age=18446744073709551615", u64::MAX, false),
            (
                "; IncludeSubDomains ;; MAX-AGE\t= \"00300\" ; preload;",
                300,
                true,
            ),
            (
                r#"ext="a\";includeSubDomains;b"; max-age="3\60"; v=x"#,
                360,
                false,
            ),
        ] {
            assert_eq!(
                parse(value.as_bytes()),
                Some(Policy {
                    max_age,
                    include_subdomains,
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn rejects_missing_invalid_and_duplicate_directives() {
        for value in [
            "",
            "includeSubDomains",
            "max-age",
            "max-age=",
            "max-age=\"\"",
            "max-age=+1",
            "max-age=-1",
            "max-age=18446744073709551616",
            "max-age=1; MAX-AGE=1",
            "max-age=1; includeSubDomains; includesubdomains",
            "max-age=1; x=1; X",
            "max-age=1; includeSubDomains=true",
            "max-age=1 includeSubDomains",
            "max-age=1, max-age=2",
            "max-age=1; =value",
            "max-age=1; x=",
            "max-age=1; x=a/b",
            "max-age=1; x=\"unfinished",
            "max-age=1; x=\"dangling\\",
            "max-age=1; x=\"bad\r\"",
            "max-age=1; x=\"ok\"trailing",
        ] {
            assert_eq!(parse(value.as_bytes()), None, "{value:?}");
        }
    }
}
