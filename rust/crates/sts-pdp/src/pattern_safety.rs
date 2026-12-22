// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/pattern_safety.js`, as the save of a policy asks it (#2220): a
//! regular expression a backtracking engine could be made to spend
//! exponential or polynomial time on is refused when the document is
//! written, and `xacml_validate.js`'s `patternProblemsIn()`, which finds
//! every literal pattern in a document.
//!
//! Rust's `regex` is linear-time and needs none of it. It is held because
//! the same documents are evaluated by the Node service and by remote PEPs,
//! and the two must accept the same ones.

use sts_xacml::policy::{
    Expression, ExpressionHolder, PolicyNode, Rule, Target,
};

/// `XacmlProperties.REGEX_PATTERN_MAX`, in UTF-16 code units.
const PATTERN_MAX: usize = 1024;

/// `PatternSafety.problem(pattern, PATTERN_MAX)`; '' where there is none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(pattern: &str) -> String {
    let units: Vec<u16> = pattern.encode_utf16().collect();
    if units.is_empty() {
        return String::new();
    }
    if units.len() > PATTERN_MAX {
        return format!(
            "it is {} characters long, and at most {} are accepted",
            units.len(),
            PATTERN_MAX
        );
    }
    let p: Vec<char> = pattern.chars().collect();
    if has_backreference(&p) {
        return "it uses a backreference, which a pattern here may not"
            .to_string();
    }
    if nested_quantifier(&p) {
        return "it applies a quantifier to a group that is itself quantified \
                or an alternation, the shape that makes a match take \
                exponential time; write the repetition once"
            .to_string();
    }
    if adjacent_quantified_dots(&p) {
        return "it repeats a quantified dot with nothing but grouping \
                between the dots, which takes polynomial time; keep each \
                quantified dot bounded by a literal"
            .to_string();
    }
    String::new()
}

/// `/\\[1-9]|\\k</`.
fn has_backreference(p: &[char]) -> bool {
    p.windows(2)
        .any(|w| w[0] == '\\' && ('1'..='9').contains(&w[1]))
        || p.windows(3).any(|w| w == ['\\', 'k', '<'])
}

/// The character at an index; NUL past the end, which no test below names.
fn at(p: &[char], i: usize) -> char {
    p.get(i).copied().unwrap_or('\0')
}

/// The index after a character class whose body starts at `from`.
fn after_class(p: &[char], from: usize) -> usize {
    let mut j = from;
    while j < p.len() && p[j] != ']' {
        j += if p[j] == '\\' { 2 } else { 1 };
    }
    j + 1
}

/// `PatternSafety.nestedQuantifier()`.
fn nested_quantifier(p: &[char]) -> bool {
    let repeats = |i: usize| matches!(at(p, i), '+' | '*' | '{');
    let mut stack: Vec<bool> = Vec::new();
    let mark = |stack: &mut Vec<bool>| {
        if let Some(top) = stack.last_mut() {
            *top = true;
        }
    };
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '\\' => i += 2,
            '[' => {
                i = after_class(p, i + 1);
                if repeats(i) {
                    mark(&mut stack);
                }
            }
            '(' => {
                stack.push(false);
                i += 1;
            }
            ')' => {
                let risky = stack.pop().unwrap_or(false);
                i += 1;
                if risky && (repeats(i) || at(p, i) == '?') {
                    return true;
                }
                if risky || repeats(i) {
                    mark(&mut stack);
                }
            }
            c => {
                let optional = c == '?' && i > 0 && p[i - 1] != '(';
                if c == '|' || repeats(i) || optional {
                    mark(&mut stack);
                }
                i += 1;
            }
        }
    }
    false
}

/// Whether a stretch between two dots only groups.
fn grouping_only(gap: &[char]) -> bool {
    let mut i = 0;
    while i < gap.len() {
        if gap[i..].starts_with(&['(', '?', ':']) {
            i += 3;
        } else if matches!(gap[i], '(' | ')' | '|' | '^' | '$') {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// `PatternSafety.adjacentQuantifiedDots()`.
fn adjacent_quantified_dots(p: &[char]) -> bool {
    let mut i = 0;
    let mut previous: Option<usize> = None;
    while i < p.len() {
        match p[i] {
            '\\' => i += 2,
            '[' => {
                let mut j = i + 1;
                if at(p, j) == '^' {
                    j += 1;
                }
                if at(p, j) == ']' {
                    j += 1;
                }
                i = after_class(p, j);
            }
            '.' if matches!(at(p, i + 1), '*' | '+' | '?' | '{') => {
                let mut end = i + 2;
                if p[i + 1] == '{' {
                    end = p[i + 1..]
                        .iter()
                        .position(|c| *c == '}')
                        .map_or(p.len(), |found| i + 1 + found + 1);
                }
                if at(p, end) == '?' {
                    end += 1;
                }
                if previous.is_some_and(|from| grouping_only(&p[from..i])) {
                    return true;
                }
                previous = Some(end);
                i = end;
            }
            _ => i += 1,
        }
    }
    false
}

/// `patternProblemsIn(policy)`: a sentence for every refused literal
/// pattern in the document, each once.
///
/// The ORDER is this walk's, document order; Node's walk is a stack and
/// says the same sentences last to first within a node.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problems_in(policy: &PolicyNode) -> Vec<String> {
    let mut found = Found(Vec::new());
    found.node(policy);
    found.0
}

struct Found(Vec<String>);

impl Found {
    fn literal(&mut self, function_id: &str, pattern: &str) {
        let name = function_id.rsplit(':').next().unwrap_or(function_id);
        if !name.ends_with("-regexp-match") {
            return;
        }
        let why = problem(pattern);
        if why.is_empty() {
            return;
        }
        let shown: String = pattern.chars().take(80).collect();
        let said = format!("{name}'s pattern \"{shown}\" is refused: {why}.");
        if !self.0.contains(&said) {
            self.0.push(said);
        }
    }

    fn node(&mut self, node: &PolicyNode) {
        match node {
            PolicyNode::Policy(p) => {
                self.target(p.target.as_ref());
                for expression in p.variables.values() {
                    self.expression(expression);
                }
                for rule in &p.rules {
                    self.rule(rule);
                }
                self.holders(&p.obligations);
                self.holders(&p.advice);
            }
            PolicyNode::PolicySet(s) => {
                self.target(s.target.as_ref());
                for child in &s.children {
                    self.node(child);
                }
                self.holders(&s.obligations);
                self.holders(&s.advice);
            }
            PolicyNode::PolicyIdReference { .. }
            | PolicyNode::PolicySetIdReference { .. } => {}
        }
    }

    fn rule(&mut self, rule: &Rule) {
        self.target(rule.target.as_ref());
        if let Some(condition) = &rule.condition {
            self.expression(condition);
        }
        self.holders(&rule.obligations);
        self.holders(&rule.advice);
    }

    fn holders(&mut self, holders: &[ExpressionHolder]) {
        for holder in holders {
            for one in &holder.assignments {
                self.expression(&one.expression);
            }
        }
    }

    fn target(&mut self, target: Option<&Target>) {
        for any in target.iter().flat_map(|t| &t.any_of) {
            for all in &any.all_of {
                for one in &all.matches {
                    if let Expression::Value(value) = &one.value {
                        self.literal(&one.match_id, &value.lexical);
                    }
                }
            }
        }
    }

    fn expression(&mut self, expression: &Expression) {
        if let Expression::Apply(apply) = expression {
            if let Some(Expression::Value(value)) = apply.args.first() {
                self.literal(&apply.function_id, &value.lexical);
            }
            for one in &apply.args {
                self.expression(one);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refused_shapes_are_found() {
        assert_eq!(problem(""), "");
        assert_eq!(problem("a.*b.*c"), "");
        assert!(problem("(a+)+").contains("exponential"));
        assert!(problem("(a|b)*").contains("exponential"));
        assert!(problem(".*(.*)").contains("polynomial"));
        assert!(problem(r"(a)\1").contains("backreference"));
        assert!(problem(&"a".repeat(1025)).contains("1025 characters"));
    }
}
