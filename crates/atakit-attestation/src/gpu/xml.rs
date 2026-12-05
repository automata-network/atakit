//! The signed NVIDIA SWID profile uses inclusive C14N 1.1, with no comments,
//! document types, custom entities, processing instructions, or xml:* attributes.
//! Reject constructs outside this profile before computing canonical bytes.
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use xmlparser::{ElementEnd, Token, Tokenizer};

type Namespaces<'a> = BTreeMap<&'a str, String>;
type Attr<'a> = (&'a str, &'a str, String);

pub(super) struct Node<'a> {
    prefix: &'a str,
    name: &'a str,
    ns: Namespaces<'a>,
    attrs: Vec<Attr<'a>>,
    content: Vec<Content<'a>>,
}
enum Content<'a> {
    Node(Node<'a>),
    Text(String),
}

impl<'a> Node<'a> {
    fn uri(&self, prefix: &str) -> &str {
        self.ns.get(prefix).map(String::as_str).unwrap_or("")
    }
    pub fn named(&self, uri: &str, name: &str) -> bool {
        self.uri(self.prefix) == uri && self.name == name
    }
    pub fn children(&self) -> impl Iterator<Item = &Self> {
        self.content.iter().filter_map(|c| match c {
            Content::Node(n) => Some(n),
            _ => None,
        })
    }
    pub fn count(&self, uri: &str, name: &str) -> usize {
        usize::from(self.named(uri, name))
            + self
                .children()
                .map(|child| child.count(uri, name))
                .sum::<usize>()
    }
    pub fn one(&self, uri: &str, name: &str) -> Result<&Self> {
        let mut found = self.children().filter(|n| n.named(uri, name));
        let node = found
            .next()
            .with_context(|| format!("missing XML element {name}"))?;
        ensure!(found.next().is_none(), "duplicate XML element {name}");
        Ok(node)
    }
    pub fn attr(&self, uri: &str, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(p, n, _)| {
                *n == name
                    && if p.is_empty() {
                        uri.is_empty()
                    } else {
                        self.uri(p) == uri
                    }
            })
            .map(|a| a.2.as_str())
    }
    pub fn text(&self) -> Result<&str> {
        match self.content.as_slice() {
            [Content::Text(t)] => Ok(t),
            _ => bail!("expected XML text"),
        }
    }
    pub fn canonical(&self, skip: Option<&Self>) -> Vec<u8> {
        let mut out = String::new();
        self.render(&Namespaces::new(), skip, &mut out);
        out.into_bytes()
    }
    fn render(&self, parent: &Namespaces, skip: Option<&Self>, out: &mut String) {
        if skip.is_some_and(|n| std::ptr::eq(n, self)) {
            return;
        }
        let qname = |out: &mut String, p: &str, n: &str| {
            if !p.is_empty() {
                out.push_str(p);
                out.push(':');
            }
            out.push_str(n);
        };
        out.push('<');
        qname(out, self.prefix, self.name);
        for (p, v) in &self.ns {
            if parent.get(p) != Some(v) {
                out.push_str(" xmlns");
                if !p.is_empty() {
                    out.push(':');
                    out.push_str(p);
                }
                out.push_str("=\"");
                escape(v, true, out);
                out.push('"');
            }
        }
        for (p, n, v) in &self.attrs {
            out.push(' ');
            qname(out, p, n);
            out.push_str("=\"");
            escape(v, true, out);
            out.push('"');
        }
        out.push('>');
        for c in &self.content {
            match c {
                Content::Node(n) => n.render(&self.ns, skip, out),
                Content::Text(t) => escape(t, false, out),
            }
        }
        out.push_str("</");
        qname(out, self.prefix, self.name);
        out.push('>');
    }
}

fn escape(text: &str, attribute: bool, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' if !attribute => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' if attribute => out.push_str("&#x9;"),
            '\n' if attribute => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

fn xml_value(input: &str, attribute: bool) -> Result<String> {
    let mut normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    if attribute {
        normalized = normalized.replace(['\t', '\n'], " ");
    }
    let mut value = String::new();
    let mut rest = normalized.as_str();
    while let Some((literal, entity)) = rest.split_once('&') {
        value.push_str(literal);
        let (name, tail) = entity.split_once(';').context("unterminated XML entity")?;
        value.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => bail!("unsupported XML entity"),
        });
        rest = tail;
    }
    value.push_str(rest);
    Ok(value)
}

pub(super) fn parse(bytes: &[u8]) -> Result<Node<'_>> {
    ensure!(
        bytes.len() <= super::MAX_REFERENCE,
        "oversized NVIDIA reference"
    );
    let xml = std::str::from_utf8(bytes)?;
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut count = 0;
    for token in Tokenizer::from(xml) {
        match token? {
            Token::Declaration {
                version, encoding, ..
            } => ensure!(
                version.as_str() == "1.0"
                    && encoding.is_none_or(|e| e.as_str().eq_ignore_ascii_case("utf-8")),
                "unsupported XML declaration"
            ),
            Token::Comment { .. } => {}
            Token::ElementStart { prefix, local, .. } => {
                count += 1;
                ensure!(
                    stack.len() < 12 && count <= 1024 && root.is_none(),
                    "excess XML elements"
                );
                let ns = stack.last().map(|n| n.ns.clone()).unwrap_or_default();
                stack.push(Node {
                    prefix: prefix.as_str(),
                    name: local.as_str(),
                    ns,
                    attrs: Vec::new(),
                    content: Vec::new(),
                });
            }
            Token::Attribute {
                prefix,
                local,
                value,
                ..
            } => {
                let node = stack.last_mut().context("attribute outside element")?;
                let (p, n, v) = (prefix.as_str(), local.as_str(), value.as_str());
                ensure!(
                    node.attrs.len() < 64 && p != "xml",
                    "unsupported XML attribute"
                );
                ensure!(
                    !node.attrs.iter().any(|&(ap, an, _)| ap == p && an == n),
                    "duplicate XML attribute"
                );
                node.attrs.push((p, n, xml_value(v, true)?));
            }
            Token::ElementEnd { end, .. } => {
                if !matches!(end, ElementEnd::Close(..)) {
                    let node = stack.last_mut().context("unexpected element end")?;
                    let mut attrs = Vec::new();
                    for (p, n, v) in node.attrs.drain(..) {
                        if p == "xmlns" || (p.is_empty() && n == "xmlns") {
                            ensure!(
                                !v.is_empty()
                                    && v.len() < 256
                                    && !matches!(n, "xml")
                                    && (v.starts_with("http://") || v.starts_with("https://"))
                                    && node.ns.len() < 12,
                                "invalid namespace"
                            );
                            node.ns.insert(if p.is_empty() { "" } else { n }, v);
                        } else {
                            attrs.push((p, n, v));
                        }
                    }
                    ensure!(
                        (node.prefix.is_empty() || node.ns.contains_key(node.prefix))
                            && attrs
                                .iter()
                                .all(|(p, _, _)| p.is_empty() || node.ns.contains_key(p)),
                        "undeclared namespace"
                    );
                    let key = |a: &Attr<'_>| {
                        (
                            if a.0.is_empty() { "" } else { node.uri(a.0) }.to_owned(),
                            a.1.to_owned(),
                        )
                    };
                    attrs.sort_by_cached_key(key);
                    ensure!(
                        attrs.windows(2).all(|p| key(&p[0]) != key(&p[1])),
                        "duplicate expanded attribute"
                    );
                    node.attrs = attrs;
                }
                if !matches!(end, ElementEnd::Open) {
                    let node = stack.pop().context("unexpected XML close")?;
                    if let ElementEnd::Close(p, n) = end {
                        ensure!(
                            p.as_str() == node.prefix && n.as_str() == node.name,
                            "unmatched XML close"
                        );
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.content.push(Content::Node(node));
                    } else {
                        root = Some(node);
                    }
                }
            }
            Token::Text { text } => {
                if let Some(node) = stack.last_mut() {
                    let text = xml_value(text.as_str(), false)?;
                    if let Some(Content::Text(previous)) = node.content.last_mut() {
                        previous.push_str(&text);
                    } else {
                        node.content.push(Content::Text(text));
                    }
                } else {
                    ensure!(text.as_str().trim().is_empty(), "text outside XML root");
                }
            }
            _ => bail!("unsupported XML construct in NVIDIA reference"),
        }
    }
    ensure!(stack.is_empty(), "unterminated XML document");
    root.context("missing XML root")
}

#[test]
fn canonicalizes_xml_declaration_comments_newlines_and_predefined_entities() {
    let xml = b"<?xml version='1.0' encoding='UTF-8'?><!--before--><a b='&quot;&amp;&lt;&gt;&apos;\r\nX'>one\rtwo\r\n&lt;&amp;<!--mid-->&gt;</a>";
    assert_eq!(
        parse(xml).unwrap().canonical(None),
        b"<a b=\"&quot;&amp;&lt;>' X\">one\ntwo\n&lt;&amp;&gt;</a>"
    );
    for xml in [
        "<!DOCTYPE x><x/>",
        "<!DOCTYPE x [<!ENTITY e 'external'>]><x>&e;</x>",
        "<x>&external;</x>",
    ] {
        assert!(parse(xml.as_bytes()).is_err());
    }
}
