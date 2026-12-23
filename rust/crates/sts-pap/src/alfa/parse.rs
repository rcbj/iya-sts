// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ALFA read into a policy.
//!
//! **Nesting is bounded** ([`MAX_DEPTH`]): each parenthesis, negation, call
//! and nested policy is one turn of this parser's recursion.

use std::collections::BTreeMap;

use indexmap::IndexMap;
use sts_pdp::js;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::functions::FunctionLibrary;
use sts_xacml::model::{canonical_type, types, Effect};
use sts_xacml::policy::{
    AllOf, AnyOf, Apply, AssignmentExpression, AttributeValue, Designator,
    Expression, ExpressionHolder, Match, Policy, PolicyNode, PolicySet, Rule,
    Target,
};

use super::{
    algorithm_uri_of, function_for_operator, function_named, mirror,
    ALGORITHMS, CATEGORIES, F1,
};
use crate::tree::{js_keys, MAX_DEPTH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Number,
    Word,
    Punct,
    End,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    value: String,
    line: usize,
}

type Parsed<T> = Result<T, String>;

const PAIRS: [&str; 6] = ["==", "!=", ">=", "<=", "&&", "||"];
const MARKS: &str = "{}(),=><!$[]";

fn tokenize(text: &str) -> Parsed<Vec<Token>> {
    let source: Vec<char> = text.chars().collect();
    let at = |i: usize| source.get(i).copied();
    let is_digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while let Some(c) = at(i) {
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if js::is_space(c) {
            i += 1;
            continue;
        }
        if c == '/' && at(i + 1) == Some('/') {
            while at(i).is_some_and(|c| c != '\n') {
                i += 1;
            }
            continue;
        }
        if c == '/' && at(i + 1) == Some('*') {
            let from = i + 2;
            let end = (from..source.len().saturating_sub(1))
                .find(|n| source[*n] == '*' && source[n + 1] == '/')
                .ok_or_else(|| {
                    format!("An unterminated /* comment at line {line}.")
                })?;
            line += source[i..end].iter().filter(|c| **c == '\n').count();
            i = end + 2;
            continue;
        }
        let mut push = |kind: Kind, value: String| {
            tokens.push(Token { kind, value, line });
        };
        if c == '"' {
            let mut value = String::new();
            i += 1;
            while at(i).is_some_and(|c| c != '"') {
                if at(i) == Some('\\') {
                    i += 1;
                }
                value.extend(at(i));
                i += 1;
            }
            if i >= source.len() {
                return Err(format!("An unterminated string at line {line}."));
            }
            i += 1;
            push(Kind::Text, value);
            continue;
        }
        if c.is_ascii_digit() || (c == '-' && is_digit(at(i + 1))) {
            let mut value = String::from(c);
            i += 1;
            while let Some(c) = at(i).filter(|c| {
                c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-')
            }) {
                if matches!(c, '+' | '-') && !value.ends_with(['e', 'E']) {
                    break;
                }
                value.push(c);
                i += 1;
            }
            push(Kind::Number, value);
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let word: String = source[i..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                .collect();
            i += word.len();
            push(Kind::Word, word);
            continue;
        }
        let two: String = source[i..].iter().take(2).collect();
        let mark = if PAIRS.contains(&two.as_str()) {
            two
        } else if MARKS.contains(c) {
            c.to_string()
        } else {
            return Err(format!(
                "Unexpected character \"{c}\" at line {line}."
            ));
        };
        i += mark.len();
        push(Kind::Punct, mark);
    }
    tokens.push(Token {
        kind: Kind::End,
        value: String::new(),
        line,
    });
    Ok(tokens)
}

/// What an `attribute` declaration says.
struct Declared {
    category: String,
    attribute_id: String,
    data_type: String,
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    end: Token,
    depth: usize,
    attributes: BTreeMap<String, Declared>,
}

fn value(type_uri: &str, lexical: String) -> Expression {
    Expression::Value(AttributeValue {
        type_uri: type_uri.to_string(),
        lexical,
        namespaces: None,
        xpath_category: None,
    })
}

fn apply(function_id: impl Into<String>, args: Vec<Expression>) -> Expression {
    Expression::Apply(Apply {
        function_id: function_id.into(),
        description: String::new(),
        args,
    })
}

// The datatype an ALFA name is; `or_uri` takes a URI as well.
fn type_named(name: &str, or_uri: bool) -> Option<&'static str> {
    DataTypes::standard()
        .all()
        .find(|row| row.name() == name || (or_uri && row.uri() == name))
        .map(|row| row.uri())
}

fn type_of(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Value(v) => Some(canonical_type(&v.type_uri).to_string()),
        Expression::Designator(d) => {
            Some(canonical_type(&d.data_type).to_string())
        }
        Expression::Apply(a) => FunctionLibrary::standard()
            .get(&a.function_id)
            .and_then(|d| d.signature.returns.type_uri.clone()),
        _ => None,
    }
    .filter(|uri| !uri.is_empty())
}

// `comparisonOf()`: an operator as the function it is at the operands'
// type. An attribute on the left of a value is turned round, which is the
// order a Match has.
fn comparison_of(
    left: Expression,
    symbol: &str,
    right: Expression,
    line: usize,
) -> Parsed<Apply> {
    let of = |function_id: String, args: Vec<Expression>| Apply {
        function_id,
        description: String::new(),
        args,
    };
    let type_uri = type_of(&right)
        .or_else(|| type_of(&left))
        .unwrap_or_else(|| types::STRING.to_string());
    if symbol == "!=" {
        let equal =
            function_for_operator("==", &type_uri).ok_or_else(|| {
                format!(
                    "There is no equality function for {type_uri} (line \
                     {line})."
                )
            })?;
        let inner = apply(equal, vec![left, right]);
        return Ok(of(format!("{F1}not"), vec![inner]));
    }
    let Some(uri) = function_for_operator(symbol, &type_uri) else {
        let name = DataTypes::standard()
            .get(&type_uri)
            .map_or(type_uri.as_str(), |row| row.name());
        return Err(format!(
            "The operator \"{symbol}\" has no XACML function for {name} at \
             line {line}. Not every datatype is ordered — boolean and anyURI \
             have equality and no comparison."
        ));
    };
    if matches!(left, Expression::Designator(_))
        && matches!(right, Expression::Value(_))
    {
        let mirrored = function_for_operator(mirror(symbol), &type_uri);
        return Ok(of(mirrored.unwrap_or(uri), vec![right, left]));
    }
    Ok(of(uri, vec![left, right]))
}

// Exactly a literal and then an attribute.
fn as_match(function_id: String, args: Vec<Expression>) -> Option<Match> {
    match <[Expression; 2]>::try_from(args) {
        Ok([value @ Expression::Value(_), d @ Expression::Designator(_)]) => {
            Some(Match {
                match_id: function_id,
                value,
                reference: d,
            })
        }
        _ => None,
    }
}

impl Parser {
    fn peek(&self, offset: usize) -> &Token {
        self.tokens.get(self.at + offset).unwrap_or(&self.end)
    }

    fn next(&mut self) -> Token {
        let token = self.peek(0).clone();
        self.at += 1;
        token
    }

    fn is_at(&self, value: &str, offset: usize) -> bool {
        let token = self.peek(offset);
        token.value == value && matches!(token.kind, Kind::Word | Kind::Punct)
    }

    fn is(&self, value: &str) -> bool {
        self.is_at(value, 0)
    }

    // One more level of recursion, let go of by `up()`.
    fn down(&mut self) -> Parsed<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(format!(
                "The document nests more than {MAX_DEPTH} deep at line {}, \
                 which this service does not read.",
                self.peek(0).line
            ));
        }
        Ok(())
    }

    fn up(&mut self) {
        self.depth -= 1;
    }

    fn expect(&mut self, wanted: &str) -> Parsed<Token> {
        let token = self.next();
        if token.value != wanted {
            return Err(format!(
                "Expected \"{wanted}\" at line {} but found \"{}\".",
                token.line, token.value
            ));
        }
        Ok(token)
    }

    fn of_kind(&mut self, kind: Kind, what: &str) -> Parsed<String> {
        let token = self.next();
        if token.kind != kind {
            return Err(format!(
                "Expected {what} at line {} but found \"{}\".",
                token.line, token.value
            ));
        }
        Ok(token.value)
    }

    fn word(&mut self) -> Parsed<String> {
        self.of_kind(Kind::Word, "a name")
    }

    fn text(&mut self) -> Parsed<String> {
        self.of_kind(Kind::Text, "a quoted string")
    }

    // `= "…"` after a member's name, which is taken too.
    fn member(&mut self) -> Parsed<String> {
        self.next();
        self.expect("=")?;
        self.text()
    }

    fn attribute_declaration(&mut self) -> Parsed<()> {
        self.expect("attribute")?;
        let name = self.word()?;
        self.expect("{")?;
        let mut category = String::new();
        let mut attribute_id = String::new();
        let mut data_type = String::new();
        while !self.is("}") {
            let key = self.word()?;
            self.expect("=")?;
            match key.as_str() {
                "category" => {
                    let token = self.next();
                    category = if token.kind == Kind::Text {
                        token.value.clone()
                    } else {
                        CATEGORIES
                            .iter()
                            .find(|(known, _)| *known == token.value)
                            .map(|(_, uri)| uri.to_string())
                            .unwrap_or_default()
                    };
                    if category.is_empty() {
                        let names = CATEGORIES.map(|(name, _)| name);
                        return Err(format!(
                            "Unknown category \"{}\" at line {}. The names \
                             are: {}, or a category URI in quotes.",
                            token.value,
                            token.line,
                            names.join(", ")
                        ));
                    }
                }
                "id" => attribute_id = self.text()?,
                "type" => {
                    let token = self.next();
                    data_type = type_named(&token.value, true)
                        .ok_or_else(|| {
                            format!(
                                "Unknown datatype \"{}\" at line {}.",
                                token.value, token.line
                            )
                        })?
                        .to_string();
                }
                _ => {
                    return Err(format!(
                        "An attribute declaration takes category, id and \
                         type; \"{key}\" is not one of them."
                    ))
                }
            }
        }
        self.expect("}")?;
        if category.is_empty()
            || attribute_id.is_empty()
            || data_type.is_empty()
        {
            return Err(format!(
                "The attribute \"{name}\" must declare all three of \
                 category, id and type."
            ));
        }
        self.attributes.insert(
            name,
            Declared {
                category,
                attribute_id,
                data_type,
            },
        );
        Ok(())
    }

    // `nameReference()`: a declared attribute, or a function named without
    // being applied.
    fn name_reference(&self, token: &Token) -> Parsed<Expression> {
        let name = &token.value;
        if let Some(declared) = self.attributes.get(name) {
            return Ok(Expression::Designator(Designator {
                category: declared.category.clone(),
                attribute_id: declared.attribute_id.clone(),
                data_type: declared.data_type.clone(),
                issuer: None,
                must_be_present: false,
            }));
        }
        if let Some(uri) = function_named(name) {
            return Ok(Expression::Function(uri.to_string()));
        }
        let known: Vec<&str> =
            self.attributes.keys().map(String::as_str).collect();
        let known = if known.is_empty() {
            "Nothing is declared in this document.".to_string()
        } else {
            format!("Declared here: {}.", known.join(", "))
        };
        Err(format!(
            "The attribute \"{name}\" is used at line {} and never declared. \
             ALFA references attributes by a short name; the category, id \
             and type come from an `attribute {name} {{ ... }}` declaration. \
             It is not the name of a function this engine implements either, \
             which is the OTHER thing a bare word may be — the first argument \
             of a higher-order function such as `anyOfAny`. {known}",
            token.line
        ))
    }

    fn qualified(
        &mut self,
        named: Expression,
        token: &Token,
    ) -> Parsed<Expression> {
        let line = self.expect("[")?.line;
        let name = &token.value;
        let Expression::Designator(mut designator) = named else {
            return Err(format!(
                "\"{name}\" at line {line} is a function, and only an \
                 attribute takes [mustbepresent] or [issuer=\"...\"]."
            ));
        };
        let mut seen: Vec<String> = Vec::new();
        while !self.is("]") {
            let word = self.word()?;
            if !matches!(word.as_str(), "mustbepresent" | "issuer") {
                return Err(format!(
                    "Unknown qualifier \"{word}\" on \"{name}\" at line \
                     {line}. An attribute takes mustbepresent and \
                     issuer=\"...\"."
                ));
            }
            if seen.contains(&word) {
                return Err(format!(
                    "\"{word}\" is given twice on \"{name}\" at line {line}."
                ));
            }
            if word == "mustbepresent" {
                designator.must_be_present = true;
            } else {
                self.expect("=")?;
                designator.issuer = Some(self.text()?);
            }
            seen.push(word);
        }
        self.expect("]")?;
        Ok(Expression::Designator(designator))
    }

    fn primary(&mut self) -> Parsed<Expression> {
        self.down()?;
        let read = self.primary_here();
        self.up();
        read
    }

    fn primary_here(&mut self) -> Parsed<Expression> {
        let token = self.next();
        match (token.kind, token.value.as_str()) {
            (Kind::Text, _) => Ok(value(types::STRING, token.value)),
            (Kind::Number, text) => {
                let type_uri = if text.contains(['.', 'e', 'E']) {
                    types::DOUBLE
                } else {
                    types::INTEGER
                };
                Ok(value(type_uri, token.value))
            }
            (Kind::Punct, "(") => {
                let inner = self.expression()?;
                self.expect(")")?;
                Ok(inner)
            }
            (Kind::Punct, "!") => {
                Ok(apply(format!("{F1}not"), vec![self.primary()?]))
            }
            (Kind::Punct, "$") => Ok(Expression::VariableRef(self.word()?)),
            (Kind::Word, "true" | "false") => {
                Ok(value(types::BOOLEAN, token.value))
            }
            (Kind::Word, _) if self.is("(") => self.call(&token),
            (Kind::Word, _) => {
                let named = self.name_reference(&token)?;
                if self.is("[") {
                    self.qualified(named, &token)
                } else {
                    Ok(named)
                }
            }
            _ => Err(format!(
                "Unexpected \"{}\" at line {}.",
                token.value, token.line
            )),
        }
    }

    // `name(…)`: a literal of a named datatype, or a function applied.
    fn call(&mut self, name: &Token) -> Parsed<Expression> {
        self.next();
        if let Some(type_uri) = type_named(&name.value, false) {
            if self.peek(0).kind == Kind::Text && self.is_at(")", 1) {
                let lexical = self.text()?;
                self.expect(")")?;
                return Ok(value(type_uri, lexical));
            }
        }
        let mut args = Vec::new();
        if !self.is(")") {
            args.push(self.expression()?);
            while self.is(",") {
                self.next();
                args.push(self.expression()?);
            }
        }
        self.expect(")")?;
        match function_named(&name.value) {
            Some(uri) => Ok(apply(uri, args)),
            None => Err(format!(
                "There is no function called \"{}\" at line {}.",
                name.value, name.line
            )),
        }
    }

    fn comparison(&mut self) -> Parsed<Expression> {
        let left = self.primary()?;
        let token = self.peek(0).clone();
        let compares = token.kind == Kind::Punct
            && matches!(
                token.value.as_str(),
                "==" | "!=" | ">=" | "<=" | ">" | "<"
            );
        if !compares {
            return Ok(left);
        }
        self.next();
        let right = self.primary()?;
        comparison_of(left, &token.value, right, token.line)
            .map(Expression::Apply)
    }

    fn conjunction(&mut self) -> Parsed<Expression> {
        let mut args = vec![self.comparison()?];
        while self.is("&&") || self.is("and") {
            self.next();
            args.push(self.comparison()?);
        }
        Ok(joined("and", args))
    }

    fn expression(&mut self) -> Parsed<Expression> {
        let mut args = vec![self.conjunction()?];
        while self.is("||") || self.is("or") {
            self.next();
            args.push(self.conjunction()?);
        }
        Ok(joined("or", args))
    }

    fn target_clause(&mut self) -> Parsed<AnyOf> {
        self.expect("target")?;
        self.expect("clause")?;
        let mut all_of = Vec::new();
        let mut matches = vec![self.match_term()?];
        loop {
            if self.is("and") || self.is("&&") {
                self.next();
                matches.push(self.match_term()?);
            } else if self.is("or") || self.is("||") {
                self.next();
                all_of.push(AllOf { matches });
                matches = vec![self.match_term()?];
            } else {
                break;
            }
        }
        all_of.push(AllOf { matches });
        Ok(AnyOf { all_of })
    }

    fn match_term(&mut self) -> Parsed<Match> {
        let token = self.peek(0).clone();
        if token.kind == Kind::Word
            && self.is_at("(", 1)
            && function_named(&token.value).is_some()
        {
            let line = token.line;
            let call = match self.primary()? {
                Expression::Apply(a) if a.args.len() == 2 => a,
                _ => {
                    return Err(format!(
                        "A target clause written as a call needs exactly two \
                         arguments (line {line})."
                    ))
                }
            };
            return as_match(call.function_id, call.args).ok_or_else(|| {
                format!(
                    "A target clause call takes a literal and then an \
                     attribute (line {line})."
                )
            });
        }
        let left = self.primary()?;
        let operator = self.next();
        let symbols = ["==", ">=", "<=", ">", "<"];
        if operator.kind != Kind::Punct
            || !symbols.contains(&operator.value.as_str())
        {
            return Err(format!(
                "A target clause compares an attribute with a value using \
                 one of {}; found \"{}\" at line {}. `!=` is not available \
                 in a target — XACML has no not-equal match function — so \
                 put it in a condition instead.",
                symbols.join(", "),
                operator.value,
                operator.line
            ));
        }
        let right = self.primary()?;
        let applied =
            comparison_of(left, &operator.value, right, operator.line)?;
        as_match(applied.function_id, applied.args).ok_or_else(|| {
            format!(
                "A target clause compares one attribute with one literal \
                 value (line {}).",
                operator.line
            )
        })
    }

    // `on permit { … }`: obligations and advice, into the two lists.
    fn holder_block(
        &mut self,
        obligations: &mut Vec<ExpressionHolder>,
        advice: &mut Vec<ExpressionHolder>,
    ) -> Parsed<()> {
        self.next();
        let on = if self.word()? == "permit" {
            Effect::Permit.as_str()
        } else {
            Effect::Deny.as_str()
        };
        self.expect("{")?;
        while !self.is("}") {
            let keyword = self.word()?;
            if !matches!(keyword.as_str(), "obligation" | "advice") {
                return Err(format!(
                    "An `on {}` block holds obligations and advice; \
                     \"{keyword}\" is neither.",
                    on.to_lowercase()
                ));
            }
            let id = self.text_or_word()?;
            let mut assignments = Vec::new();
            self.expect("{")?;
            while !self.is("}") {
                let attribute_id = self.text_or_word()?;
                self.expect("=")?;
                assignments.push(AssignmentExpression {
                    attribute_id,
                    category: None,
                    issuer: None,
                    expression: self.expression()?,
                });
            }
            self.expect("}")?;
            let into = if keyword == "advice" {
                &mut *advice
            } else {
                &mut *obligations
            };
            into.push(ExpressionHolder {
                id,
                on: on.to_string(),
                assignments,
            });
        }
        self.expect("}")?;
        Ok(())
    }

    fn text_or_word(&mut self) -> Parsed<String> {
        if self.peek(0).kind == Kind::Text {
            self.text()
        } else {
            self.word()
        }
    }

    fn rule_block(&mut self) -> Parsed<Rule> {
        self.expect("rule")?;
        let mut id = self.word()?;
        self.expect("{")?;
        let mut effect = None;
        let mut description = String::new();
        let mut condition = None;
        let mut any_of = Vec::new();
        let (mut obligations, mut advice) = (Vec::new(), Vec::new());
        while !self.is("}") {
            if self.is("permit") || self.is("deny") {
                effect = Some(if self.next().value == "permit" {
                    Effect::Permit
                } else {
                    Effect::Deny
                });
            } else if self.is("id") {
                id = self.member()?;
            } else if self.is("description") {
                description = self.member()?;
            } else if self.is("target") {
                any_of.push(self.target_clause()?);
            } else if self.is("condition") {
                self.next();
                condition = Some(self.expression()?);
            } else if self.is("on") {
                self.holder_block(&mut obligations, &mut advice)?;
            } else {
                let token = self.peek(0);
                return Err(format!(
                    "Unexpected \"{}\" inside a rule at line {}. A rule \
                     holds permit or deny, an id, target clauses, a \
                     condition, and `on permit` / `on deny` blocks.",
                    token.value, token.line
                ));
            }
        }
        self.expect("}")?;
        let Some(effect) = effect else {
            return Err(format!(
                "The rule \"{id}\" says neither permit nor deny. Every XACML \
                 rule has an Effect and there is no default."
            ));
        };
        Ok(Rule {
            id,
            effect,
            description,
            target: target_of(any_of),
            condition,
            obligations,
            advice,
        })
    }

    fn policy_block(&mut self) -> Parsed<PolicyNode> {
        self.down()?;
        let read = self.policy_here();
        self.up();
        read
    }

    fn policy_here(&mut self) -> Parsed<PolicyNode> {
        let keyword = self.next().value;
        let is_set = keyword == "policyset";
        let mut id = self.word()?;
        self.expect("{")?;
        let mut version = "1.0".to_string();
        let mut description = String::new();
        let mut algorithm = None;
        let mut any_of = Vec::new();
        let mut variables: IndexMap<String, Expression> = IndexMap::new();
        let mut rules = Vec::new();
        let mut children = Vec::new();
        let (mut obligations, mut advice) = (Vec::new(), Vec::new());
        while !self.is("}") {
            if self.is("id") {
                id = self.member()?;
            } else if self.is("version") {
                version = self.member()?;
            } else if self.is("description") {
                description = self.member()?;
            } else if self.is("apply") {
                self.next();
                let name = self.word()?;
                let Some(uri) = algorithm_uri_of(&name, is_set) else {
                    let names: Vec<&str> = ALGORITHMS
                        .iter()
                        .filter(|(_, rule, _)| is_set || rule.is_some())
                        .map(|(name, _, _)| *name)
                        .collect();
                    return Err(format!(
                        "There is no {}-combining algorithm called \
                         \"{name}\". The names are: {}.",
                        if is_set { "policy" } else { "rule" },
                        names.join(", ")
                    ));
                };
                algorithm = Some(uri.to_string());
            } else if self.is("target") {
                any_of.push(self.target_clause()?);
            } else if self.is("rule") {
                rules.push(self.rule_block()?);
            } else if self.is("policy") || self.is("policyset") {
                children.push(self.policy_block()?);
            } else if self.is("on") {
                self.holder_block(&mut obligations, &mut advice)?;
            } else if self.is("$") {
                self.next();
                let id = self.word()?;
                self.expect("=")?;
                variables.insert(id, self.expression()?);
            } else {
                let token = self.peek(0);
                return Err(format!(
                    "Unexpected \"{}\" inside a {keyword} at line {}.",
                    token.value, token.line
                ));
            }
        }
        self.expect("}")?;
        let Some(combining_alg_id) = algorithm else {
            return Err(format!(
                "The {keyword} \"{id}\" has no `apply` line. A combining \
                 algorithm is the single most consequential line in a policy \
                 and there is deliberately no default."
            ));
        };
        let target = target_of(any_of);
        if is_set {
            return Ok(PolicyNode::PolicySet(PolicySet {
                id,
                description,
                version,
                combining_alg_id,
                xpath_version: None,
                target,
                children,
                combiner_parameters: Vec::new(),
                policy_combiner_parameters: Vec::new(),
                policy_set_combiner_parameters: Vec::new(),
                obligations,
                advice,
                max_delegation_depth: None,
            }));
        }
        let ordered = js_keys(variables.keys())
            .into_iter()
            .map(|id| (id.clone(), variables[id].clone()))
            .collect();
        Ok(PolicyNode::Policy(Policy {
            id,
            description,
            version,
            combining_alg_id,
            xpath_version: None,
            target,
            variables: ordered,
            rules,
            combiner_parameters: Vec::new(),
            rule_combiner_parameters: Vec::new(),
            obligations,
            advice,
            max_delegation_depth: None,
        }))
    }

    fn document(&mut self) -> Parsed<PolicyNode> {
        self.expect("namespace")?;
        self.word()?;
        self.expect("{")?;
        let mut root = None;
        while !self.is("}") {
            if self.is("attribute") {
                self.attribute_declaration()?;
            } else if self.is("import") {
                self.next();
                while self.peek(0).kind != Kind::End
                    && !["{", "policy", "policyset", "attribute"]
                        .iter()
                        .any(|word| self.is(word))
                {
                    self.next();
                }
            } else if self.is("policy") || self.is("policyset") {
                let parsed = self.policy_block()?;
                if root.is_some() {
                    return Err("This document holds more than one top-level \
                                policy. A PDP evaluates ONE document, so \
                                wrap them in a policyset and say which \
                                combining algorithm joins them."
                        .to_string());
                }
                root = Some(parsed);
            } else {
                let token = self.peek(0);
                return Err(format!(
                    "Unexpected \"{}\" at line {} inside the namespace.",
                    token.value, token.line
                ));
            }
        }
        self.expect("}")?;
        root.ok_or_else(|| {
            "This document declares a namespace and no policy in it."
                .to_string()
        })
    }
}

fn target_of(any_of: Vec<AnyOf>) -> Option<Target> {
    (!any_of.is_empty()).then_some(Target { any_of })
}

// `chain()`: one operand is itself, several are one call.
fn joined(function: &str, mut args: Vec<Expression>) -> Expression {
    match args.pop() {
        Some(only) if args.is_empty() => only,
        Some(last) => {
            args.push(last);
            apply(format!("{F1}{function}"), args)
        }
        None => apply(format!("{F1}{function}"), args),
    }
}

/// `parse()`: the one policy an ALFA document holds, or why there is none.
/// It is not validated here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse(text: &str) -> Result<PolicyNode, String> {
    let tokens = tokenize(text)?;
    let end = Token {
        kind: Kind::End,
        value: String::new(),
        line: tokens.last().map_or(1, |t| t.line),
    };
    let mut parser = Parser {
        tokens,
        at: 0,
        end,
        depth: 0,
        attributes: BTreeMap::new(),
    };
    parser.document()
}
