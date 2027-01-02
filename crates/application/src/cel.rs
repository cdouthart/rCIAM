use std::collections::HashMap;

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::AuthContext;
use rciam_domain::models::token_contract::ClaimType;
use serde_json::Value;

/// Static types used for save-time CEL type-checking against `AuthContext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CelType {
    Dyn,
    Null,
    Bool,
    Int,
    Double,
    String,
    List(Box<CelType>),
    Map(Box<CelType>, Box<CelType>),
}

impl CelType {
    #[must_use]
    pub fn is_compatible_with_claim(&self, expected: ClaimType) -> bool {
        match expected {
            ClaimType::Json => true,
            ClaimType::String => matches!(self, Self::String | Self::Dyn | Self::Null),
            ClaimType::Bool => matches!(self, Self::Bool | Self::Dyn),
            ClaimType::Int => matches!(self, Self::Int | Self::Dyn),
            ClaimType::StringList => match self {
                Self::Dyn => true,
                Self::List(inner) => matches!(inner.as_ref(), Self::String | Self::Dyn),
                _ => false,
            },
        }
    }
}

/// Compiled CEL expression ready for fast repeated evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledCel {
    pub source: String,
    pub expr: Expr,
    pub inferred_type: CelType,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Null,
    Bool(bool),
    Int(i64),
    Double(f64),
    String(String),
    Ident(String),
    List(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
    Member {
        target: Box<Expr>,
        field: String,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Has {
        target: Box<Expr>,
        field: String,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Cond {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Call {
        target: Option<Box<Expr>>,
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

const MAX_PARSE_DEPTH: usize = 32;
const MAX_EVAL_DEPTH: usize = 32;
const MAX_EVAL_STEPS: usize = 10_000;
const MAX_STRING_BYTES: usize = 65_536;
const MAX_COLLECTION_LEN: usize = 1_024;

/// Compiles and statically type-checks a CEL expression against `AuthContext`.
pub fn compile_cel(source: &str, expected: ClaimType) -> Result<CompiledCel, DomainError> {
    let tokens = tokenize(source).map_err(DomainError::Validation)?;
    let mut parser = Parser::new(&tokens);
    let expr = parser.parse_expr().map_err(DomainError::Validation)?;
    if !parser.is_eof() {
        return Err(DomainError::Validation(format!(
            "unexpected trailing token in CEL expression '{source}'"
        )));
    }
    let env = TypeEnv::default_auth_context();
    let inferred_type = type_check(&expr, &env).map_err(DomainError::Validation)?;
    if !inferred_type.is_compatible_with_claim(expected) {
        return Err(DomainError::Validation(format!(
            "CEL expression '{source}' produces {inferred_type:?}, incompatible with expected claim type {expected:?}"
        )));
    }
    Ok(CompiledCel {
        source: source.to_owned(),
        expr,
        inferred_type,
    })
}

/// Evaluates a pre-compiled CEL expression against `AuthContext`.
pub fn eval_cel(compiled: &CompiledCel, ctx: &AuthContext) -> Result<Value, DomainError> {
    let locals = HashMap::new();
    let mut budget = EvalBudget::default();
    eval_expr(&compiled.expr, ctx, &locals, &mut budget)
}

/// Native fast-path dot-separated lookup into `AuthContext` (no CEL VM overhead).
#[must_use]
pub fn resolve_path(ctx: &AuthContext, path: &str) -> Option<Value> {
    let mut parts = path.split('.');
    let root = parts.next()?;
    let mut current = resolve_root(ctx, root)?;
    for segment in parts {
        current = step_member(current, segment)?;
    }
    if current.is_null() {
        None
    } else {
        Some(current)
    }
}

fn resolve_root(ctx: &AuthContext, root: &str) -> Option<Value> {
    match root {
        "tenant_id" => Some(Value::String(ctx.tenant_id.clone())),
        "tenant_slug" => Some(Value::String(ctx.tenant_slug.clone())),
        "tenant" => serde_json::to_value(&ctx.tenant).ok(),
        "client" => ctx
            .client
            .as_ref()
            .and_then(|c| serde_json::to_value(c).ok()),
        "org" => ctx.org.as_ref().map(|o| {
            serde_json::json!({
                "id": o.id,
                "org_id": o.id,
                "slug": o.slug,
                "org_slug": o.slug,
                "display_name": o.display_name,
                "roles": o.roles,
                "org_roles": o.roles,
                "metadata": o.metadata,
            })
        }),
        "org_id" => ctx.org.as_ref().map(|o| Value::String(o.id.clone())),
        "org_slug" => ctx.org.as_ref().map(|o| Value::String(o.slug.clone())),
        "org_roles" => ctx
            .org
            .as_ref()
            .map(|o| Value::Array(o.roles.iter().cloned().map(Value::String).collect())),
        "request" => serde_json::to_value(&ctx.request).ok(),
        "user" => ctx.user.as_ref().and_then(|u| serde_json::to_value(u).ok()),
        "groups" => Some(Value::Array(
            ctx.groups.iter().cloned().map(Value::String).collect(),
        )),
        "roles" => Some(Value::Array(
            ctx.roles.iter().cloned().map(Value::String).collect(),
        )),
        "client_roles" => Some(Value::Array(
            ctx.client_roles
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        )),
        "permissions" => Some(Value::Array(
            ctx.permissions.iter().cloned().map(Value::String).collect(),
        )),
        "upstream_claims" => ctx.upstream_claims.clone().map(Value::Object),
        "rest_response" => ctx.rest_response.clone(),
        _ => None,
    }
}

fn step_member(val: Value, field: &str) -> Option<Value> {
    match val {
        Value::Object(mut map) => map.remove(field),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Int(i64),
    Double(f64),
    String(String),
    Bool(bool),
    Null,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Dot,
    Comma,
    Colon,
    Question,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    AndAnd,
    OrOr,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    In,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                i += 1;
            }
            b'?' => {
                tokens.push(Token::Question);
                i += 1;
            }
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'%' => {
                tokens.push(Token::Percent);
                i += 1;
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    tokens.push(Token::BangEq);
                    i += 2;
                } else {
                    tokens.push(Token::Bang);
                    i += 1;
                }
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    tokens.push(Token::EqEq);
                    i += 2;
                } else {
                    return Err("unexpected '=' in CEL expression (use '==')".into());
                }
            }
            b'&' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    tokens.push(Token::AndAnd);
                    i += 2;
                } else {
                    return Err("unexpected '&' in CEL expression (use '&&')".into());
                }
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    tokens.push(Token::OrOr);
                    i += 2;
                } else {
                    return Err("unexpected '|' in CEL expression (use '||')".into());
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    tokens.push(Token::LtEq);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    tokens.push(Token::GtEq);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            b'"' | b'\'' => {
                let quote = ch;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err("unterminated escape in CEL string".into());
                        }
                        match bytes[i] {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'r' => s.push('\r'),
                            b'\\' => s.push('\\'),
                            b'"' => s.push('"'),
                            b'\'' => s.push('\''),
                            other => s.push(other as char),
                        }
                        i += 1;
                    } else if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        let ch_str = input[i..]
                            .chars()
                            .next()
                            .ok_or_else(|| "invalid UTF-8 in CEL string".to_owned())?;
                        s.push(ch_str);
                        i += ch_str.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated string literal in CEL expression".into());
                }
                tokens.push(Token::String(s));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                let mut is_double = false;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    is_double = true;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let slice = &input[start..i];
                if is_double {
                    let v: f64 = slice
                        .parse()
                        .map_err(|e| format!("invalid float '{slice}': {e}"))?;
                    tokens.push(Token::Double(v));
                } else {
                    let v: i64 = slice
                        .parse()
                        .map_err(|e| format!("invalid int '{slice}': {e}"))?;
                    tokens.push(Token::Int(v));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &input[start..i];
                match ident {
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    "null" => tokens.push(Token::Null),
                    "in" => tokens.push(Token::In),
                    _ => tokens.push(Token::Ident(ident.to_owned())),
                }
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' in CEL expression",
                    other as char
                ));
            }
        }
    }

    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    const fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn with_depth<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_PARSE_DEPTH {
            self.depth = self.depth.saturating_sub(1);
            return Err(format!(
                "CEL expression exceeds maximum parser nesting depth of {MAX_PARSE_DEPTH}"
            ));
        }
        let res = f(self);
        self.depth = self.depth.saturating_sub(1);
        res
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), String> {
        match self.next() {
            Some(tok) if tok == expected => Ok(()),
            Some(tok) => Err(format!("expected {expected:?}, got {tok:?}")),
            None => Err(format!("expected {expected:?}, got EOF")),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.with_depth(Self::parse_ternary)
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_or()?;
        if matches!(self.peek(), Some(Token::Question)) {
            self.next();
            let then_expr = self.parse_expr()?;
            self.expect(&Token::Colon)?;
            let else_expr = self.parse_expr()?;
            return Ok(Expr::Cond {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        Ok(cond)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_relation()?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next();
            let right = self.parse_relation()?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_relation(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Some(Token::EqEq) => BinaryOp::Eq,
                Some(Token::BangEq) => BinaryOp::Ne,
                Some(Token::Lt) => BinaryOp::Lt,
                Some(Token::LtEq) => BinaryOp::Le,
                Some(Token::Gt) => BinaryOp::Gt,
                Some(Token::GtEq) => BinaryOp::Ge,
                Some(Token::In) => BinaryOp::In,
                _ => break,
            };
            self.next();
            let right = self.parse_add()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinaryOp::Add,
                Some(Token::Minus) => BinaryOp::Sub,
                _ => break,
            };
            self.next();
            let right = self.parse_mul()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinaryOp::Mul,
                Some(Token::Slash) => BinaryOp::Div,
                Some(Token::Percent) => BinaryOp::Mod,
                _ => break,
            };
            self.next();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(Token::Bang) => {
                self.next();
                let inner = self.with_depth(Self::parse_unary)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(inner),
                })
            }
            Some(Token::Minus) => {
                self.next();
                let inner = self.with_depth(Self::parse_unary)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(inner),
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(Token::Dot) => {
                    self.next();
                    let field = match self.next() {
                        Some(Token::Ident(name)) => name.clone(),
                        other => {
                            return Err(format!("expected field name after '.', got {other:?}"));
                        }
                    };
                    if matches!(self.peek(), Some(Token::LParen)) {
                        let args = self.parse_arg_list()?;
                        expr = Expr::Call {
                            target: Some(Box::new(expr)),
                            name: field,
                            args,
                        };
                    } else {
                        expr = Expr::Member {
                            target: Box::new(expr),
                            field,
                        };
                    }
                }
                Some(Token::LBracket) => {
                    self.next();
                    let index = self.parse_expr()?;
                    self.expect(&Token::RBracket)?;
                    expr = Expr::Index {
                        target: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Expr>, String> {
        self.expect(&Token::LParen)?;
        let mut args = Vec::new();
        if !matches!(self.peek(), Some(Token::RParen)) {
            loop {
                args.push(self.parse_expr()?);
                if matches!(self.peek(), Some(Token::Comma)) {
                    self.next();
                } else {
                    break;
                }
            }
        }
        self.expect(&Token::RParen)?;
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.next().cloned() {
            Some(Token::Null) => Ok(Expr::Null),
            Some(Token::Bool(b)) => Ok(Expr::Bool(b)),
            Some(Token::Int(i)) => Ok(Expr::Int(i)),
            Some(Token::Double(d)) => Ok(Expr::Double(d)),
            Some(Token::String(s)) => Ok(Expr::String(s)),
            Some(Token::Ident(name)) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    let args = self.parse_arg_list()?;
                    if name == "has" {
                        if args.len() != 1 {
                            return Err("has() requires exactly 1 argument".into());
                        }
                        let Some(Expr::Member { target, field }) = args.into_iter().next() else {
                            return Err("has() argument must be a field selection (e.g. has(user.attributes.dept))".into());
                        };
                        return Ok(Expr::Has { target, field });
                    }
                    Ok(Expr::Call {
                        target: None,
                        name,
                        args,
                    })
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            Some(Token::LParen) => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Some(Token::LBracket) => {
                let mut items = Vec::new();
                if !matches!(self.peek(), Some(Token::RBracket)) {
                    loop {
                        items.push(self.parse_expr()?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::List(items))
            }
            Some(Token::LBrace) => {
                let mut entries = Vec::new();
                if !matches!(self.peek(), Some(Token::RBrace)) {
                    loop {
                        let k = self.parse_expr()?;
                        self.expect(&Token::Colon)?;
                        let v = self.parse_expr()?;
                        entries.push((k, v));
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::Map(entries))
            }
            other => Err(format!("unexpected token in CEL primary: {other:?}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Static Type Checker
// ---------------------------------------------------------------------------

struct TypeEnv {
    vars: HashMap<String, CelType>,
}

impl TypeEnv {
    fn default_auth_context() -> Self {
        let mut vars = HashMap::new();
        vars.insert("tenant_id".into(), CelType::String);
        vars.insert("tenant_slug".into(), CelType::String);
        vars.insert("groups".into(), CelType::List(Box::new(CelType::String)));
        vars.insert("roles".into(), CelType::List(Box::new(CelType::String)));
        vars.insert(
            "client_roles".into(),
            CelType::List(Box::new(CelType::String)),
        );
        vars.insert(
            "permissions".into(),
            CelType::List(Box::new(CelType::String)),
        );
        vars.insert(
            "upstream_claims".into(),
            CelType::Map(Box::new(CelType::String), Box::new(CelType::Dyn)),
        );
        vars.insert("rest_response".into(), CelType::Dyn);
        vars.insert("tenant".into(), CelType::Dyn);
        vars.insert("client".into(), CelType::Dyn);
        vars.insert("org".into(), CelType::Dyn);
        vars.insert("org_id".into(), CelType::String);
        vars.insert("org_slug".into(), CelType::String);
        vars.insert("org_roles".into(), CelType::List(Box::new(CelType::String)));
        vars.insert("request".into(), CelType::Dyn);
        vars.insert("user".into(), CelType::Dyn);
        Self { vars }
    }

    fn with_local(&self, name: String, ty: CelType) -> Self {
        let mut next = self.vars.clone();
        next.insert(name, ty);
        Self { vars: next }
    }
}

fn known_member_type(root: &str, field: &str) -> Option<CelType> {
    match (root, field) {
        ("user", "id" | "email") => Some(CelType::String),
        ("user", "email_verified") => Some(CelType::Bool),
        ("user", "display_name") => Some(CelType::String),
        ("user", "attributes") => Some(CelType::Map(
            Box::new(CelType::String),
            Box::new(CelType::Dyn),
        )),
        ("tenant", "id" | "slug" | "display_name" | "issuer") => Some(CelType::String),
        ("tenant", "attributes") => Some(CelType::Map(
            Box::new(CelType::String),
            Box::new(CelType::Dyn),
        )),
        ("client", "id" | "name" | "kind" | "software_id") => Some(CelType::String),
        ("client", "allowed_resources") => Some(CelType::List(Box::new(CelType::String))),
        ("org", "id" | "org_id" | "slug" | "org_slug" | "display_name") => Some(CelType::String),
        ("org", "roles" | "org_roles") => Some(CelType::List(Box::new(CelType::String))),
        ("org", "metadata") => Some(CelType::Map(
            Box::new(CelType::String),
            Box::new(CelType::Dyn),
        )),
        ("request", "client_id" | "grant_type") => Some(CelType::String),
        ("request", "scopes") => Some(CelType::List(Box::new(CelType::String))),
        _ => None,
    }
}

fn type_check(expr: &Expr, env: &TypeEnv) -> Result<CelType, String> {
    match expr {
        Expr::Null => Ok(CelType::Null),
        Expr::Bool(_) => Ok(CelType::Bool),
        Expr::Int(_) => Ok(CelType::Int),
        Expr::Double(_) => Ok(CelType::Double),
        Expr::String(_) => Ok(CelType::String),
        Expr::Ident(name) => env
            .vars
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown identifier '{name}' in CEL expression")),
        Expr::List(items) => {
            let mut elem_ty: Option<CelType> = None;
            for item in items {
                let ty = type_check(item, env)?;
                elem_ty = Some(match elem_ty {
                    None => ty,
                    Some(prev) if prev == ty => prev,
                    Some(_) => CelType::Dyn,
                });
            }
            Ok(CelType::List(Box::new(elem_ty.unwrap_or(CelType::Dyn))))
        }
        Expr::Map(entries) => {
            for (k, v) in entries {
                let _ = type_check(k, env)?;
                let _ = type_check(v, env)?;
            }
            Ok(CelType::Map(
                Box::new(CelType::String),
                Box::new(CelType::Dyn),
            ))
        }
        Expr::Member { target, field } => {
            if let Expr::Ident(root) = target.as_ref()
                && let Some(ty) = known_member_type(root, field)
            {
                return Ok(ty);
            }
            let target_ty = type_check(target, env)?;
            match target_ty {
                CelType::Dyn => Ok(CelType::Dyn),
                CelType::Map(_, v) => Ok(*v),
                other => Err(format!("cannot access field '{field}' on type {other:?}")),
            }
        }
        Expr::Index { target, index } => {
            let target_ty = type_check(target, env)?;
            let _ = type_check(index, env)?;
            match target_ty {
                CelType::List(inner) => Ok(*inner),
                CelType::Map(_, v) => Ok(*v),
                CelType::Dyn => Ok(CelType::Dyn),
                other => Err(format!("cannot index into {other:?}")),
            }
        }
        Expr::Has { target, .. } => {
            let _ = type_check(target, env)?;
            Ok(CelType::Bool)
        }
        Expr::Unary { op, expr } => {
            let ty = type_check(expr, env)?;
            match op {
                UnaryOp::Not => {
                    if matches!(ty, CelType::Bool | CelType::Dyn) {
                        Ok(CelType::Bool)
                    } else {
                        Err(format!("'!' requires bool, got {ty:?}"))
                    }
                }
                UnaryOp::Neg => match ty {
                    CelType::Int | CelType::Double | CelType::Dyn => Ok(ty),
                    _ => Err(format!("unary '-' requires numeric type, got {ty:?}")),
                },
            }
        }
        Expr::Binary { op, left, right } => {
            let lt = type_check(left, env)?;
            let rt = type_check(right, env)?;
            match op {
                BinaryOp::Or | BinaryOp::And => Ok(CelType::Bool),
                BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => Ok(CelType::Bool),
                BinaryOp::In => match rt {
                    CelType::List(_) | CelType::Map(_, _) | CelType::Dyn => Ok(CelType::Bool),
                    _ => Err(format!(
                        "'in' right-hand side must be list or map, got {rt:?}"
                    )),
                },
                BinaryOp::Add => match (&lt, &rt) {
                    (CelType::String, CelType::String) => Ok(CelType::String),
                    (CelType::List(a), CelType::List(b)) => {
                        if a == b {
                            Ok(CelType::List(a.clone()))
                        } else {
                            Ok(CelType::List(Box::new(CelType::Dyn)))
                        }
                    }
                    (CelType::Int, CelType::Int) => Ok(CelType::Int),
                    (CelType::Double, _) | (_, CelType::Double) => Ok(CelType::Double),
                    (CelType::Dyn, _) | (_, CelType::Dyn) => Ok(CelType::Dyn),
                    _ => Err(format!("invalid '+' operands: {lt:?} and {rt:?}")),
                },
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => match (&lt, &rt) {
                    (CelType::Int, CelType::Int) => Ok(CelType::Int),
                    (CelType::Double, _) | (_, CelType::Double) => Ok(CelType::Double),
                    (CelType::Dyn, _) | (_, CelType::Dyn) => Ok(CelType::Dyn),
                    _ => Err(format!(
                        "numeric operator requires numbers, got {lt:?} and {rt:?}"
                    )),
                },
            }
        }
        Expr::Cond {
            cond,
            then_expr,
            else_expr,
        } => {
            let ct = type_check(cond, env)?;
            if !matches!(ct, CelType::Bool | CelType::Dyn) {
                return Err(format!("ternary condition must be bool, got {ct:?}"));
            }
            let tt = type_check(then_expr, env)?;
            let et = type_check(else_expr, env)?;
            if tt == et { Ok(tt) } else { Ok(CelType::Dyn) }
        }
        Expr::Call { target, name, args } => type_check_call(target.as_deref(), name, args, env),
    }
}

fn type_check_call(
    target: Option<&Expr>,
    name: &str,
    args: &[Expr],
    env: &TypeEnv,
) -> Result<CelType, String> {
    match (target, name) {
        (None, "size") => {
            if args.len() != 1 {
                return Err("size() requires 1 argument".into());
            }
            let _ = type_check(&args[0], env)?;
            Ok(CelType::Int)
        }
        (None, "string") => {
            if args.len() != 1 {
                return Err("string() requires 1 argument".into());
            }
            let _ = type_check(&args[0], env)?;
            Ok(CelType::String)
        }
        (Some(tgt), "size") => {
            if !args.is_empty() {
                return Err(".size() takes no arguments".into());
            }
            let _ = type_check(tgt, env)?;
            Ok(CelType::Int)
        }
        (Some(tgt), "startsWith" | "endsWith" | "contains") => {
            if args.len() != 1 {
                return Err(format!(".{name}() requires 1 string argument"));
            }
            let _ = type_check(tgt, env)?;
            let _ = type_check(&args[0], env)?;
            Ok(CelType::Bool)
        }
        (Some(tgt), "toLowerCase" | "toUpperCase" | "trim") => {
            if !args.is_empty() {
                return Err(format!(".{name}() takes no arguments"));
            }
            let _ = type_check(tgt, env)?;
            Ok(CelType::String)
        }
        (Some(tgt), "substring") => {
            if args.is_empty() || args.len() > 2 {
                return Err(".substring() requires 1 or 2 arguments".into());
            }
            let _ = type_check(tgt, env)?;
            for a in args {
                let _ = type_check(a, env)?;
            }
            Ok(CelType::String)
        }
        (Some(tgt), "replace") => {
            if args.len() != 2 {
                return Err(".replace() requires 2 arguments".into());
            }
            let _ = type_check(tgt, env)?;
            let _ = type_check(&args[0], env)?;
            let _ = type_check(&args[1], env)?;
            Ok(CelType::String)
        }
        (Some(tgt), "split") => {
            if args.len() != 1 {
                return Err(".split() requires 1 argument".into());
            }
            let _ = type_check(tgt, env)?;
            let _ = type_check(&args[0], env)?;
            Ok(CelType::List(Box::new(CelType::String)))
        }
        (Some(tgt), "filter" | "map" | "all" | "exists") => {
            if args.len() != 2 {
                return Err(format!(".{name}(var, expr) requires 2 arguments"));
            }
            let Expr::Ident(var_name) = &args[0] else {
                return Err(format!(".{name}() first argument must be an identifier"));
            };
            let tgt_ty = type_check(tgt, env)?;
            let elem_ty = match &tgt_ty {
                CelType::List(inner) => inner.as_ref().clone(),
                CelType::Dyn => CelType::Dyn,
                other => return Err(format!(".{name}() requires a list target, got {other:?}")),
            };
            let child_env = env.with_local(var_name.clone(), elem_ty);
            let body_ty = type_check(&args[1], &child_env)?;
            match name {
                "filter" => Ok(tgt_ty),
                "map" => Ok(CelType::List(Box::new(body_ty))),
                "all" | "exists" => Ok(CelType::Bool),
                _ => Ok(CelType::Dyn),
            }
        }
        _ => Err(format!("unsupported CEL function '{name}'")),
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

#[derive(Default)]
struct EvalBudget {
    steps: usize,
    depth: usize,
}

impl EvalBudget {
    fn step(&mut self) -> Result<(), DomainError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > MAX_EVAL_STEPS {
            return Err(DomainError::Validation(format!(
                "CEL evaluation exceeded step budget of {MAX_EVAL_STEPS}"
            )));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), DomainError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_EVAL_DEPTH {
            self.depth = self.depth.saturating_sub(1);
            return Err(DomainError::Validation(format!(
                "CEL evaluation exceeded maximum depth of {MAX_EVAL_DEPTH}"
            )));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn check_string_cap(len: usize) -> Result<(), DomainError> {
    if len > MAX_STRING_BYTES {
        return Err(DomainError::Validation(format!(
            "CEL string length {len} exceeds maximum of {MAX_STRING_BYTES} bytes"
        )));
    }
    Ok(())
}

fn check_collection_cap(len: usize) -> Result<(), DomainError> {
    if len > MAX_COLLECTION_LEN {
        return Err(DomainError::Validation(format!(
            "CEL collection length {len} exceeds maximum of {MAX_COLLECTION_LEN} items"
        )));
    }
    Ok(())
}

fn eval_expr(
    expr: &Expr,
    ctx: &AuthContext,
    locals: &HashMap<String, Value>,
    budget: &mut EvalBudget,
) -> Result<Value, DomainError> {
    budget.step()?;
    budget.enter()?;
    let res = eval_expr_inner(expr, ctx, locals, budget);
    budget.leave();
    res
}

fn eval_expr_inner(
    expr: &Expr,
    ctx: &AuthContext,
    locals: &HashMap<String, Value>,
    budget: &mut EvalBudget,
) -> Result<Value, DomainError> {
    match expr {
        Expr::Null => Ok(Value::Null),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(i) => Ok(Value::Number((*i).into())),
        Expr::Double(d) => Ok(serde_json::Number::from_f64(*d)
            .map(Value::Number)
            .unwrap_or(Value::Null)),
        Expr::String(s) => {
            check_string_cap(s.len())?;
            Ok(Value::String(s.clone()))
        }
        Expr::Ident(name) => {
            if let Some(val) = locals.get(name) {
                return Ok(val.clone());
            }
            Ok(resolve_root(ctx, name).unwrap_or(Value::Null))
        }
        Expr::List(items) => {
            check_collection_cap(items.len())?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_expr(item, ctx, locals, budget)?);
            }
            Ok(Value::Array(out))
        }
        Expr::Map(entries) => {
            check_collection_cap(entries.len())?;
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                let kv = eval_expr(k, ctx, locals, budget)?;
                let key_str = match kv {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                check_string_cap(key_str.len())?;
                out.insert(key_str, eval_expr(v, ctx, locals, budget)?);
            }
            Ok(Value::Object(out))
        }
        Expr::Member { target, field } => {
            let tgt = eval_expr(target, ctx, locals, budget)?;
            Ok(step_member(tgt, field).unwrap_or(Value::Null))
        }
        Expr::Index { target, index } => {
            let tgt = eval_expr(target, ctx, locals, budget)?;
            let idx = eval_expr(index, ctx, locals, budget)?;
            match (tgt, idx) {
                (Value::Array(arr), Value::Number(n)) => {
                    let i = n.as_u64().and_then(|u| usize::try_from(u).ok());
                    Ok(i.and_then(|u| arr.get(u).cloned()).unwrap_or(Value::Null))
                }
                (Value::Object(mut map), Value::String(k)) => {
                    Ok(map.remove(&k).unwrap_or(Value::Null))
                }
                _ => Ok(Value::Null),
            }
        }
        Expr::Has { target, field } => {
            let tgt = eval_expr(target, ctx, locals, budget)?;
            let present = match tgt {
                Value::Object(map) => map.get(field).is_some_and(|v| !v.is_null()),
                _ => false,
            };
            Ok(Value::Bool(present))
        }
        Expr::Unary { op, expr } => {
            let val = eval_expr(expr, ctx, locals, budget)?;
            match op {
                UnaryOp::Not => Ok(Value::Bool(!as_bool(&val))),
                UnaryOp::Neg => match val {
                    Value::Number(n) => {
                        if let Some(i) = n.as_i64() {
                            let neg = i.checked_neg().ok_or_else(|| {
                                DomainError::Validation("CEL integer negation overflow".into())
                            })?;
                            Ok(Value::Number(neg.into()))
                        } else if let Some(f) = n.as_f64() {
                            Ok(serde_json::Number::from_f64(-f)
                                .map(Value::Number)
                                .unwrap_or(Value::Null))
                        } else {
                            Ok(Value::Null)
                        }
                    }
                    _ => Err(DomainError::Internal("CEL unary '-' on non-number".into())),
                },
            }
        }
        Expr::Binary { op, left, right } => match op {
            BinaryOp::And => {
                if !as_bool(&eval_expr(left, ctx, locals, budget)?) {
                    return Ok(Value::Bool(false));
                }
                Ok(Value::Bool(as_bool(&eval_expr(
                    right, ctx, locals, budget,
                )?)))
            }
            BinaryOp::Or => {
                if as_bool(&eval_expr(left, ctx, locals, budget)?) {
                    return Ok(Value::Bool(true));
                }
                Ok(Value::Bool(as_bool(&eval_expr(
                    right, ctx, locals, budget,
                )?)))
            }
            _ => {
                let lv = eval_expr(left, ctx, locals, budget)?;
                let rv = eval_expr(right, ctx, locals, budget)?;
                eval_binary(*op, lv, rv)
            }
        },
        Expr::Cond {
            cond,
            then_expr,
            else_expr,
        } => {
            if as_bool(&eval_expr(cond, ctx, locals, budget)?) {
                eval_expr(then_expr, ctx, locals, budget)
            } else {
                eval_expr(else_expr, ctx, locals, budget)
            }
        }
        Expr::Call { target, name, args } => {
            eval_call(target.as_deref(), name, args, ctx, locals, budget)
        }
    }
}

fn as_bool(val: &Value) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => {
            n.as_i64().is_some_and(|i| i != 0) || n.as_f64().is_some_and(|f| f != 0.0)
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn eval_binary(op: BinaryOp, lv: Value, rv: Value) -> Result<Value, DomainError> {
    match op {
        BinaryOp::Eq => Ok(Value::Bool(lv == rv)),
        BinaryOp::Ne => Ok(Value::Bool(lv != rv)),
        BinaryOp::In => {
            let found = match rv {
                Value::Array(arr) => arr.contains(&lv),
                Value::Object(map) => matches!(lv, Value::String(ref k) if map.contains_key(k)),
                _ => false,
            };
            Ok(Value::Bool(found))
        }
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            let ord = compare_values(&lv, &rv)?;
            let res = match op {
                BinaryOp::Lt => ord.is_lt(),
                BinaryOp::Le => ord.is_le(),
                BinaryOp::Gt => ord.is_gt(),
                BinaryOp::Ge => ord.is_ge(),
                _ => false,
            };
            Ok(Value::Bool(res))
        }
        BinaryOp::Add => match (lv, rv) {
            (Value::String(a), Value::String(b)) => {
                check_string_cap(a.len().saturating_add(b.len()))?;
                Ok(Value::String(format!("{a}{b}")))
            }
            (Value::Array(mut a), Value::Array(b)) => {
                check_collection_cap(a.len().saturating_add(b.len()))?;
                a.extend(b);
                Ok(Value::Array(a))
            }
            (Value::Number(a), Value::Number(b)) => add_numbers(&a, &b),
            _ => Err(DomainError::Internal("CEL '+' type mismatch".into())),
        },
        BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
            let (Value::Number(a), Value::Number(b)) = (lv, rv) else {
                return Err(DomainError::Internal(
                    "CEL arithmetic requires numbers".into(),
                ));
            };
            arith_numbers(op, &a, &b)
        }
        BinaryOp::And | BinaryOp::Or => Ok(Value::Bool(false)),
    }
}

fn compare_values(a: &Value, b: &Value) -> Result<std::cmp::Ordering, DomainError> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let xf = x.as_f64().unwrap_or(0.0);
            let yf = y.as_f64().unwrap_or(0.0);
            xf.partial_cmp(&yf)
                .ok_or_else(|| DomainError::Internal("CEL NaN comparison".into()))
        }
        (Value::String(x), Value::String(y)) => Ok(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Ok(x.cmp(y)),
        _ => Err(DomainError::Internal("CEL incomparable types".into())),
    }
}

fn add_numbers(a: &serde_json::Number, b: &serde_json::Number) -> Result<Value, DomainError> {
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        let sum = x
            .checked_add(y)
            .ok_or_else(|| DomainError::Validation("CEL integer addition overflow".into()))?;
        return Ok(Value::Number(sum.into()));
    }
    let xf = a.as_f64().unwrap_or(0.0);
    let yf = b.as_f64().unwrap_or(0.0);
    Ok(serde_json::Number::from_f64(xf + yf)
        .map(Value::Number)
        .unwrap_or(Value::Null))
}

fn arith_numbers(
    op: BinaryOp,
    a: &serde_json::Number,
    b: &serde_json::Number,
) -> Result<Value, DomainError> {
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        let res = match op {
            BinaryOp::Sub => x.checked_sub(y).ok_or_else(|| {
                DomainError::Validation("CEL integer subtraction overflow".into())
            })?,
            BinaryOp::Mul => x.checked_mul(y).ok_or_else(|| {
                DomainError::Validation("CEL integer multiplication overflow".into())
            })?,
            BinaryOp::Div => {
                if y == 0 {
                    return Err(DomainError::Validation("CEL division by zero".into()));
                }
                x.checked_div(y).ok_or_else(|| {
                    DomainError::Validation("CEL integer division overflow".into())
                })?
            }
            BinaryOp::Mod => {
                if y == 0 {
                    return Err(DomainError::Validation("CEL modulo by zero".into()));
                }
                x.checked_rem(y)
                    .ok_or_else(|| DomainError::Validation("CEL integer modulo overflow".into()))?
            }
            _ => 0,
        };
        return Ok(Value::Number(res.into()));
    }
    let xf = a.as_f64().unwrap_or(0.0);
    let yf = b.as_f64().unwrap_or(0.0);
    let res = match op {
        BinaryOp::Sub => xf - yf,
        BinaryOp::Mul => xf * yf,
        BinaryOp::Div => {
            if yf == 0.0 {
                return Err(DomainError::Validation("CEL division by zero".into()));
            }
            xf / yf
        }
        _ => return Err(DomainError::Internal("CEL '%' requires integers".into())),
    };
    Ok(serde_json::Number::from_f64(res)
        .map(Value::Number)
        .unwrap_or(Value::Null))
}

fn eval_call(
    target: Option<&Expr>,
    name: &str,
    args: &[Expr],
    ctx: &AuthContext,
    locals: &HashMap<String, Value>,
    budget: &mut EvalBudget,
) -> Result<Value, DomainError> {
    match (target, name) {
        (None, "size") => {
            let v = eval_expr(&args[0], ctx, locals, budget)?;
            let len = i64::try_from(value_len(&v)).unwrap_or(i64::MAX);
            Ok(Value::Number(len.into()))
        }
        (None, "string") => {
            let v = eval_expr(&args[0], ctx, locals, budget)?;
            let s = match v {
                Value::String(s) => s,
                Value::Null => "null".into(),
                other => other.to_string(),
            };
            check_string_cap(s.len())?;
            Ok(Value::String(s))
        }
        (Some(tgt), "size") => {
            let v = eval_expr(tgt, ctx, locals, budget)?;
            let len = i64::try_from(value_len(&v)).unwrap_or(i64::MAX);
            Ok(Value::Number(len.into()))
        }
        (Some(tgt), "startsWith" | "endsWith" | "contains") => {
            let Value::String(s) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(Value::Bool(false));
            };
            let Value::String(pat) = eval_expr(&args[0], ctx, locals, budget)? else {
                return Ok(Value::Bool(false));
            };
            let matched = match name {
                "startsWith" => s.starts_with(&pat),
                "endsWith" => s.ends_with(&pat),
                _ => s.contains(&pat),
            };
            Ok(Value::Bool(matched))
        }
        (Some(tgt), "toLowerCase" | "toUpperCase" | "trim") => {
            let Value::String(s) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(Value::Null);
            };
            let out = match name {
                "toLowerCase" => s.to_lowercase(),
                "toUpperCase" => s.to_uppercase(),
                _ => s.trim().to_owned(),
            };
            check_string_cap(out.len())?;
            Ok(Value::String(out))
        }
        (Some(tgt), "substring") => {
            let Value::String(s) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(Value::Null);
            };
            let start = eval_expr(&args[0], ctx, locals, budget)?
                .as_u64()
                .and_then(|u| usize::try_from(u).ok())
                .unwrap_or(0);
            let chars: Vec<char> = s.chars().collect();
            let start = start.min(chars.len());
            let end = if args.len() == 2 {
                eval_expr(&args[1], ctx, locals, budget)?
                    .as_u64()
                    .and_then(|u| usize::try_from(u).ok())
                    .unwrap_or(chars.len())
                    .clamp(start, chars.len())
            } else {
                chars.len()
            };
            let out: String = chars[start..end].iter().collect();
            check_string_cap(out.len())?;
            Ok(Value::String(out))
        }
        (Some(tgt), "replace") => {
            let Value::String(s) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(Value::Null);
            };
            let Value::String(old) = eval_expr(&args[0], ctx, locals, budget)? else {
                return Ok(Value::String(s));
            };
            let Value::String(new) = eval_expr(&args[1], ctx, locals, budget)? else {
                return Ok(Value::String(s));
            };
            let projected_len = if old.is_empty() {
                let insertions = s.chars().count().saturating_add(1);
                s.len().saturating_add(insertions.saturating_mul(new.len()))
            } else {
                let matches = s.matches(&old).count();
                s.len()
                    .saturating_sub(matches.saturating_mul(old.len()))
                    .saturating_add(matches.saturating_mul(new.len()))
            };
            check_string_cap(projected_len)?;
            let out = s.replace(&old, &new);
            check_string_cap(out.len())?;
            Ok(Value::String(out))
        }
        (Some(tgt), "split") => {
            let Value::String(s) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(Value::Array(Vec::new()));
            };
            let Value::String(sep) = eval_expr(&args[0], ctx, locals, budget)? else {
                return Ok(Value::Array(vec![Value::String(s)]));
            };
            let mut out = Vec::new();
            for part in s.split(&sep) {
                check_collection_cap(out.len().saturating_add(1))?;
                check_string_cap(part.len())?;
                out.push(Value::String(part.to_owned()));
            }
            Ok(Value::Array(out))
        }
        (Some(tgt), "filter" | "map" | "all" | "exists") => {
            let Expr::Ident(var_name) = &args[0] else {
                return Err(DomainError::Internal("CEL macro missing variable".into()));
            };
            let Value::Array(items) = eval_expr(tgt, ctx, locals, budget)? else {
                return Ok(match name {
                    "all" => Value::Bool(true),
                    "exists" => Value::Bool(false),
                    _ => Value::Array(Vec::new()),
                });
            };
            check_collection_cap(items.len())?;
            let mut next_locals = locals.clone();
            match name {
                "filter" => {
                    let mut out = Vec::new();
                    for item in items {
                        budget.step()?;
                        next_locals.insert(var_name.clone(), item.clone());
                        if as_bool(&eval_expr(&args[1], ctx, &next_locals, budget)?) {
                            out.push(item);
                        }
                    }
                    Ok(Value::Array(out))
                }
                "map" => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        budget.step()?;
                        next_locals.insert(var_name.clone(), item);
                        out.push(eval_expr(&args[1], ctx, &next_locals, budget)?);
                    }
                    Ok(Value::Array(out))
                }
                "all" => {
                    for item in items {
                        budget.step()?;
                        next_locals.insert(var_name.clone(), item);
                        if !as_bool(&eval_expr(&args[1], ctx, &next_locals, budget)?) {
                            return Ok(Value::Bool(false));
                        }
                    }
                    Ok(Value::Bool(true))
                }
                "exists" => {
                    for item in items {
                        budget.step()?;
                        next_locals.insert(var_name.clone(), item);
                        if as_bool(&eval_expr(&args[1], ctx, &next_locals, budget)?) {
                            return Ok(Value::Bool(true));
                        }
                    }
                    Ok(Value::Bool(false))
                }
                _ => Ok(Value::Null),
            }
        }
        _ => Err(DomainError::Internal(format!(
            "unsupported CEL function '{name}'"
        ))),
    }
}

fn value_len(val: &Value) -> usize {
    match val {
        Value::String(s) => s.chars().count(),
        Value::Array(a) => a.len(),
        Value::Object(m) => m.len(),
        _ => 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::auth_context::{
        ClientContext, HookStage, RequestMetadata, TenantHookContext, UserContext,
    };

    fn sample_ctx() -> AuthContext {
        let mut user_attrs = serde_json::Map::new();
        user_attrs.insert("dept".into(), serde_json::json!("engineering"));
        user_attrs.insert("level".into(), serde_json::json!(4));

        let mut tenant_attrs = serde_json::Map::new();
        tenant_attrs.insert("region".into(), serde_json::json!("us-east"));

        AuthContext {
            stage: HookStage::PreTokenIssue,
            tenant_id: "t-1".into(),
            tenant_slug: "acme".into(),
            tenant: TenantHookContext {
                id: "t-1".into(),
                slug: "acme".into(),
                display_name: "Acme".into(),
                issuer: "https://auth.example.com/t/acme".into(),
                attributes: tenant_attrs,
            },
            client: Some(ClientContext {
                id: "spa-1".into(),
                name: "SPA".into(),
                kind: "public".into(),
                allowed_resources: vec!["https://api.acme.com".into()],
                software_id: None,
            }),
            org: None,
            request: RequestMetadata {
                client_id: "spa-1".into(),
                grant_type: Some("authorization_code".into()),
                scopes: vec!["openid".into(), "email".into()],
                resources: Vec::new(),
            },
            user: Some(UserContext {
                id: "u-1".into(),
                email: "alice@acme.com".into(),
                email_verified: true,
                display_name: Some("Alice".into()),
                attributes: user_attrs,
            }),
            groups: vec!["app:admin".into(), "app:billing".into(), "hr:staff".into()],
            roles: vec!["admin".into(), "billing_manager".into()],
            client_roles: vec!["editor".into()],
            permissions: vec![
                "orders:read".into(),
                "orders:write".into(),
                "audit:read".into(),
            ],
            upstream_claims: None,
            access_token_claims: serde_json::Map::new(),
            id_token_claims: serde_json::Map::new(),
            rest_response: None,
            denied_reason: None,
        }
    }

    #[test]
    fn path_fast_lookup_resolves_nested_fields() {
        let ctx = sample_ctx();
        assert_eq!(
            resolve_path(&ctx, "user.attributes.dept"),
            Some(serde_json::json!("engineering"))
        );
        assert_eq!(
            resolve_path(&ctx, "tenant.attributes.region"),
            Some(serde_json::json!("us-east"))
        );
        assert_eq!(
            resolve_path(&ctx, "client.kind"),
            Some(serde_json::json!("public"))
        );
        assert_eq!(resolve_path(&ctx, "user.attributes.missing"), None);
    }

    #[test]
    fn cel_filter_map_and_type_check() {
        let ctx = sample_ctx();
        let compiled = compile_cel(
            "groups.filter(g, g.startsWith('app:')).map(g, g.substring(4))",
            ClaimType::StringList,
        )
        .unwrap();
        let val = eval_cel(&compiled, &ctx).unwrap();
        assert_eq!(val, serde_json::json!(["admin", "billing"]));
    }

    #[test]
    fn cel_rejects_incompatible_type_at_compile_time() {
        let err = compile_cel("user.email_verified", ClaimType::StringList).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn cel_has_and_ternary_work() {
        let ctx = sample_ctx();
        let compiled = compile_cel(
            "has(user.attributes.dept) ? user.attributes.dept : 'unknown'",
            ClaimType::String,
        )
        .unwrap();
        assert_eq!(
            eval_cel(&compiled, &ctx).unwrap(),
            serde_json::json!("engineering")
        );
    }

    #[test]
    fn cel_checked_arithmetic_rejects_i64_min_div_mod_neg_without_panic() {
        let mut ctx = sample_ctx();
        if let Some(u) = ctx.user.as_mut() {
            u.attributes
                .insert("min_int".into(), serde_json::json!(i64::MIN));
        }

        // Literal construction of i64::MIN via (-9223372036854775807 - 1) and via ctx attribute.
        for expr in [
            "(-9223372036854775807 - 1) / -1",
            "(-9223372036854775807 - 1) % -1",
            "-(-9223372036854775807 - 1)",
            "user.attributes.min_int / -1",
            "user.attributes.min_int % -1",
            "-user.attributes.min_int",
            "9223372036854775807 + 1",
            "(-9223372036854775807 - 1) - 1",
            "9223372036854775807 * 2",
        ] {
            let compiled = compile_cel(expr, ClaimType::Json).unwrap();
            let err = eval_cel(&compiled, &ctx).unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "expected Validation error for '{expr}', got {err:?}"
            );
        }
    }

    #[test]
    fn cel_rejects_deep_nesting_and_enforces_budgets() {
        let mut ctx = sample_ctx();

        // >32 nested parens must fail cleanly at parse time.
        let deep_parens = format!("{}true{}", "(".repeat(33), ")".repeat(33));
        let err = compile_cel(&deep_parens, ClaimType::Bool).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // >32 nested lists must fail cleanly at parse time.
        let deep_lists = format!("{}1{}", "[".repeat(33), "]".repeat(33));
        let err = compile_cel(&deep_lists, ClaimType::Json).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // String output amplification cap (> 65_536 bytes).
        if let Some(u) = ctx.user.as_mut() {
            u.attributes
                .insert("big".into(), serde_json::json!("a".repeat(1_000)));
        }
        let expand_expr = format!("user.attributes.big.replace('a', '{}')", "b".repeat(100));
        let compiled = compile_cel(&expand_expr, ClaimType::String).unwrap();
        assert!(eval_cel(&compiled, &ctx).is_err());

        // Step budget enforcement via large nested filter/all expression.
        ctx.groups = (0..600).map(|i| format!("g-{i}")).collect();
        let step_heavy =
            compile_cel("groups.all(x, groups.exists(y, x == y))", ClaimType::Bool).unwrap();
        let budget_err = eval_cel(&step_heavy, &ctx).unwrap_err();
        assert!(budget_err.to_string().contains("step budget"));
    }

    #[test]
    fn evaluates_rbac_roles_client_roles_and_permissions() {
        let ctx = sample_ctx();
        let has_admin = compile_cel("roles.exists(r, r == 'admin')", ClaimType::Bool).unwrap();
        assert_eq!(eval_cel(&has_admin, &ctx).unwrap(), serde_json::json!(true));

        let client_r = compile_cel("client_roles", ClaimType::StringList).unwrap();
        assert_eq!(
            eval_cel(&client_r, &ctx).unwrap(),
            serde_json::json!(["editor"])
        );

        let orders_perms = compile_cel(
            "permissions.filter(p, p.startsWith('orders:'))",
            ClaimType::StringList,
        )
        .unwrap();
        assert_eq!(
            eval_cel(&orders_perms, &ctx).unwrap(),
            serde_json::json!(["orders:read", "orders:write"])
        );
    }
}
