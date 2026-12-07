//! A narrow evaluator for device filter rules.
//!
//! It answers `Some(matched)` only when it can be sure, and `None` otherwise: an operator or
//! attribute it does not handle, a parse it does not understand, a value the case did not give,
//! or a comparison whose result depends on letter case (the docs read here do not say whether
//! comparisons ignore case).

use std::collections::BTreeMap;

/// Device attributes the case knows. `None` is a known null (an unregistered device has every
/// attribute null); a missing key is unknown.
pub type DeviceAttributes = BTreeMap<String, Option<String>>;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Open,
    Close,
    Str(String),
    List(Vec<String>),
    Word(String),
}

fn tokenize(rule: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = rule.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' {
            out.push(Token::Open);
            i += 1;
        } else if c == ')' {
            out.push(Token::Close);
            i += 1;
        } else if c == '"' || c == '\'' {
            let (s, next) = read_string(&chars, i)?;
            out.push(Token::Str(s));
            i = next;
        } else if c == '[' {
            i += 1;
            let mut items = Vec::new();
            loop {
                while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
                    i += 1;
                }
                if i >= chars.len() {
                    return None;
                }
                if chars[i] == ']' {
                    i += 1;
                    break;
                }
                if chars[i] != '"' && chars[i] != '\'' {
                    return None;
                }
                let (s, next) = read_string(&chars, i)?;
                items.push(s);
                i = next;
            }
            out.push(Token::List(items));
        } else {
            let start = i;
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(chars[i], '(' | ')' | '"' | '\'' | '[' | ']')
            {
                i += 1;
            }
            if start == i {
                return None;
            }
            out.push(Token::Word(chars[start..i].iter().collect()));
        }
    }
    Some(out)
}

fn read_string(chars: &[char], start: usize) -> Option<(String, usize)> {
    let quote = chars[start];
    let mut i = start + 1;
    let mut s = String::new();
    while i < chars.len() {
        if chars[i] == quote {
            return Some((s, i + 1));
        }
        s.push(chars[i]);
        i += 1;
    }
    None
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Or(Vec<Expr>),
    And(Vec<Expr>),
    Compare {
        attribute: String,
        op: String,
        values: Vec<String>,
    },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek_word(&self) -> Option<String> {
        match self.tokens.get(self.pos) {
            Some(Token::Word(w)) => Some(normalise_op(w)),
            _ => None,
        }
    }

    // doc: /microsoftdocs/entra-docs | filter for devices supported operators Equals NotEquals StartsWith Contains In device properties isCompliant trustType rule syntax | precedence from high to low: comparison operators, -not, -and, -or
    fn or(&mut self) -> Option<Expr> {
        let mut parts = vec![self.and()?];
        while self.peek_word().as_deref() == Some("or") {
            self.pos += 1;
            parts.push(self.and()?);
        }
        Some(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::Or(parts)
        })
    }

    fn and(&mut self) -> Option<Expr> {
        let mut parts = vec![self.factor()?];
        while self.peek_word().as_deref() == Some("and") {
            self.pos += 1;
            parts.push(self.factor()?);
        }
        Some(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::And(parts)
        })
    }

    fn factor(&mut self) -> Option<Expr> {
        match self.tokens.get(self.pos)?.clone() {
            Token::Open => {
                self.pos += 1;
                let e = self.or()?;
                if self.tokens.get(self.pos) != Some(&Token::Close) {
                    return None;
                }
                self.pos += 1;
                Some(e)
            }
            Token::Word(w) => {
                let attribute = w.strip_prefix("device.")?.to_string();
                self.pos += 1;
                let op = self.peek_word()?;
                self.pos += 1;
                let values = match self.tokens.get(self.pos)?.clone() {
                    Token::Str(s) | Token::Word(s) => vec![s],
                    Token::List(l) => l,
                    _ => return None,
                };
                self.pos += 1;
                Some(Expr::Compare {
                    attribute,
                    op,
                    values,
                })
            }
            _ => None,
        }
    }
}

/// `-startsWith` and `startsWith` both read as `startswith`.
// doc: /microsoftdocs/entra-docs | filter for devices supported operators Equals NotEquals StartsWith Contains In device properties isCompliant trustType rule syntax | operators can be used with or without the hyphen prefix
fn normalise_op(word: &str) -> String {
    word.trim_start_matches('-').to_ascii_lowercase()
}

fn parse(rule: &str) -> Option<Expr> {
    let mut p = Parser {
        tokens: tokenize(rule)?,
        pos: 0,
    };
    let e = p.or()?;
    if p.pos == p.tokens.len() {
        Some(e)
    } else {
        None
    }
}

/// Three-valued result: `Some(bool)` when known.
fn eval(expr: &Expr, attrs: &DeviceAttributes, extension_attributes_usable: bool) -> Option<bool> {
    match expr {
        Expr::And(parts) => {
            let r: Vec<Option<bool>> = parts
                .iter()
                .map(|p| eval(p, attrs, extension_attributes_usable))
                .collect();
            if r.contains(&Some(false)) {
                Some(false)
            } else if r.contains(&None) {
                None
            } else {
                Some(true)
            }
        }
        Expr::Or(parts) => {
            let r: Vec<Option<bool>> = parts
                .iter()
                .map(|p| eval(p, attrs, extension_attributes_usable))
                .collect();
            if r.contains(&Some(true)) {
                Some(true)
            } else if r.contains(&None) {
                None
            } else {
                Some(false)
            }
        }
        Expr::Compare {
            attribute,
            op,
            values,
        } => compare(attribute, op, values, attrs, extension_attributes_usable),
    }
}

fn compare(
    attribute: &str,
    op: &str,
    values: &[String],
    attrs: &DeviceAttributes,
    extension_attributes_usable: bool,
) -> Option<bool> {
    let lower = attribute.to_ascii_lowercase();
    // doc: /microsoftdocs/entra-docs | filter for devices supported operators Equals NotEquals StartsWith Contains In device properties isCompliant trustType rule syntax | for collection attributes (physicalIds, systemLabels) Contains matches whole strings in the collection; not handled here
    if lower == "physicalids" || lower == "systemlabels" {
        return None;
    }
    // doc: /microsoftdocs/entra-docs | filter for devices condition include exclude mode unregistered devices behavior policy applies | with extensionAttributes1-15 on a registered device not under device management, the policy applies only if the device is compliant or hybrid joined
    if lower.starts_with("extensionattribute") && !extension_attributes_usable {
        return None;
    }
    let value = attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attribute))
        .map(|(_, v)| v)?;
    let negative = matches!(
        op,
        "ne" | "notstartswith" | "notendswith" | "notcontains" | "notin"
    );
    if !matches!(
        op,
        "eq" | "ne"
            | "startswith"
            | "notstartswith"
            | "endswith"
            | "notendswith"
            | "contains"
            | "notcontains"
            | "in"
            | "notin"
    ) {
        return None;
    }
    let Some(actual) = value else {
        // doc: /microsoftdocs/entra-docs | filter for devices condition include exclude mode unregistered devices behavior policy applies | for an unregistered device all properties are null: positive operators do not apply the filter, negative operators do
        return Some(negative);
    };
    let exact = positive_match(op, actual, values, false)?;
    let folded = positive_match(op, actual, values, true)?;
    if exact != folded {
        return None;
    }
    Some(if negative { !exact } else { exact })
}

/// The positive form of `op` (`ne` is checked as `eq`, then negated by the caller).
fn positive_match(op: &str, actual: &str, values: &[String], fold: bool) -> Option<bool> {
    let norm = |s: &str| {
        if fold {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    let a = norm(actual);
    let single = || -> Option<String> {
        if values.len() == 1 {
            Some(norm(&values[0]))
        } else {
            None
        }
    };
    Some(match op {
        "eq" | "ne" => a == single()?,
        "startswith" | "notstartswith" => a.starts_with(&single()?),
        "endswith" | "notendswith" => a.ends_with(&single()?),
        "contains" | "notcontains" => a.contains(&single()?),
        "in" | "notin" => values.iter().any(|v| norm(v) == a),
        _ => return None,
    })
}

/// Whether the rule matches the device. `None` when the matcher cannot be sure.
pub fn rule_matches(
    rule: &str,
    attrs: Option<&DeviceAttributes>,
    extension_attributes_usable: bool,
) -> Option<bool> {
    let expr = parse(rule)?;
    eval(&expr, attrs?, extension_attributes_usable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, Option<&str>)]) -> DeviceAttributes {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
            .collect()
    }

    #[test]
    fn equals_twins() {
        let a = attrs(&[("trustType", Some("ServerAD"))]);
        assert_eq!(
            rule_matches("device.trustType -eq \"ServerAD\"", Some(&a), false),
            Some(true)
        );
        assert_eq!(
            rule_matches("device.trustType -eq \"AzureAD\"", Some(&a), false),
            Some(false)
        );
        assert_eq!(
            rule_matches("device.trustType -ne \"AzureAD\"", Some(&a), false),
            Some(true)
        );
    }

    #[test]
    fn unknown_inputs_are_none() {
        let a = attrs(&[("trustType", Some("ServerAD"))]);
        // attribute not given
        assert_eq!(
            rule_matches("device.model -eq \"x\"", Some(&a), false),
            None
        );
        // no attributes at all
        assert_eq!(
            rule_matches("device.trustType -eq \"ServerAD\"", None, false),
            None
        );
        // unsupported operator
        assert_eq!(
            rule_matches("device.trustType -match \"Server.*\"", Some(&a), false),
            None
        );
        // result depends on letter case
        assert_eq!(
            rule_matches("device.trustType -eq \"serverad\"", Some(&a), false),
            None
        );
        // parse error
        assert_eq!(rule_matches("device.trustType -eq", Some(&a), false), None);
    }

    #[test]
    fn null_attribute_twins() {
        let a = attrs(&[("extensionAttribute1", None)]);
        assert_eq!(
            rule_matches("device.extensionAttribute1 -eq \"SAW\"", Some(&a), true),
            Some(false)
        );
        assert_eq!(
            rule_matches("device.extensionAttribute1 -ne \"SAW\"", Some(&a), true),
            Some(true)
        );
        assert_eq!(
            rule_matches("device.extensionAttribute1 -ne \"SAW\"", Some(&a), false),
            None
        );
    }

    #[test]
    fn and_or_and_lists() {
        let a = attrs(&[
            ("trustType", Some("AzureAD")),
            ("isCompliant", Some("True")),
        ]);
        assert_eq!(
            rule_matches(
                "(device.trustType -eq \"ServerAD\") -or (device.isCompliant -eq \"True\")",
                Some(&a),
                false
            ),
            Some(true)
        );
        assert_eq!(
            rule_matches(
                "device.trustType -eq \"ServerAD\" -and device.isCompliant -eq \"True\"",
                Some(&a),
                false
            ),
            Some(false)
        );
        assert_eq!(
            rule_matches(
                "device.trustType -in [\"AzureAD\", \"ServerAD\"]",
                Some(&a),
                false
            ),
            Some(true)
        );
        assert_eq!(
            rule_matches("device.trustType -notIn [\"AzureAD\"]", Some(&a), false),
            Some(false)
        );
        // Unknown in an OR that is already true is still true; in an AND that is already false, false.
        assert_eq!(
            rule_matches(
                "device.isCompliant -eq \"True\" -or device.model -eq \"x\"",
                Some(&a),
                false
            ),
            Some(true)
        );
        assert_eq!(
            rule_matches(
                "device.isCompliant -eq \"False\" -and device.model -eq \"x\"",
                Some(&a),
                false
            ),
            Some(false)
        );
    }
}
