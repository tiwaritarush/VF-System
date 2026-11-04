//! The JSON path subset the DSL allows: `$.a.b`, `$.a[0].b`. Nothing else.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Key(String),
    Index(usize),
}

/// Parse a path like `$.items[0].id`. Returns `None` if it's outside the subset.
pub fn parse(path: &str) -> Option<Vec<Segment>> {
    let rest = path.strip_prefix('$')?;
    let bytes = rest.as_bytes();
    let mut segs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j == start || bytes[start].is_ascii_digit() {
                    return None;
                }
                segs.push(Segment::Key(rest[start..j].to_string()));
                i = j;
            }
            b'[' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j == start || j >= bytes.len() || bytes[j] != b']' {
                    return None;
                }
                segs.push(Segment::Index(rest[start..j].parse().ok()?));
                i = j + 1;
            }
            _ => return None,
        }
    }
    if segs.is_empty() { None } else { Some(segs) }
}

/// Look a parsed path up in a JSON value.
pub fn get<'a>(value: &'a Value, path: &[Segment]) -> Option<&'a Value> {
    path.iter().try_fold(value, |v, seg| match seg {
        Segment::Key(k) => v.get(k),
        Segment::Index(n) => v.get(*n),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_the_subset() {
        assert_eq!(parse("$.id"), Some(vec![Segment::Key("id".into())]));
        assert_eq!(
            parse("$.items[2].id"),
            Some(vec![Segment::Key("items".into()), Segment::Index(2), Segment::Key("id".into())])
        );
    }

    #[test]
    fn rejects_everything_else() {
        for bad in ["", "$", "id", "$..id", "$.*", "$[*]", "$.a[", "$.a[x]", "$.1a", "$['a']", "$.a b"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn looks_up_values() {
        let v = json!({"items": [{"id": 7}, {"id": 9}]});
        assert_eq!(get(&v, &parse("$.items[1].id").unwrap()), Some(&json!(9)));
        assert_eq!(get(&v, &parse("$.items[5].id").unwrap()), None);
    }
}
