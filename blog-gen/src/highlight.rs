//! Build-time syntax highlighting for fenced code blocks.
//!
//! Colours are emitted as CSS classes, not inline styles: the stylesheet keeps
//! ownership of the palette, so the light/dark toggle keeps working and the
//! browser never downloads a highlighter.

use std::ops::Range;

use syntect::{
    html::{line_tokens_to_classed_spans, ClassStyle},
    parsing::{ParseState, Scope, ScopeStack, ScopeStackOp, SyntaxReference, SyntaxSet},
    util::LinesWithEndings,
};

use crate::escape_html;

/// Scope atoms are generic words (`string`, `c`, `function`); the prefix keeps
/// them from colliding with the site's own class names.
const CLASS_STYLE: ClassStyle = ClassStyle::SpacedPrefixed { prefix: "hl-" };

pub struct Highlighter {
    syntaxes: SyntaxSet,
}

impl Highlighter {
    pub fn new() -> Self {
        Highlighter {
            syntaxes: SyntaxSet::load_defaults_newlines(),
        }
    }

    /// Renders one fenced block, in the `.code` frame the stylesheet rules and
    /// post.js hangs its [copy] button on. An absent or unrecognised language
    /// degrades to plain escaped text rather than failing the build.
    pub fn block(&self, lang: Option<&str>, code: &str) -> String {
        let body = lang
            .and_then(|l| self.syntaxes.find_syntax_by_token(l))
            .and_then(|syntax| self.spans(syntax, code))
            .unwrap_or_else(|| escape_html(code));

        match lang {
            Some(l) => format!(
                "<div class=\"code\"><pre><code class=\"language-{}\">{}</code></pre></div>\n",
                escape_html(l),
                body
            ),
            None => format!(
                "<div class=\"code\"><pre><code>{}</code></pre></div>\n",
                body
            ),
        }
    }

    fn spans(&self, syntax: &SyntaxReference, code: &str) -> Option<String> {
        let mut parser = ParseState::new(syntax);
        // One stack to name the plain text by, one for the spans left open.
        let mut names = ScopeStack::new();
        let mut spans = ScopeStack::new();
        let mut open = 0;
        let mut html = String::new();
        for line in LinesWithEndings::from(code) {
            let ops = parser.parse_line(line, &self.syntaxes).ok()?;
            let ops = name_plain_text(line, ops, &mut names)?;
            let (spanned, opened) =
                line_tokens_to_classed_spans(line, &ops, CLASS_STYLE, &mut spans).ok()?;
            html.push_str(&spanned);
            open += opened;
        }
        html.push_str(&"</span>".repeat(open.try_into().ok()?));
        Some(html)
    }
}

/// Adds a scope to what the grammar leaves without one, going by how it is
/// written: grammars cannot tell a type or a constant mid-expression, and some,
/// like Scala's, skip calls and operators too.
fn name_plain_text(
    line: &str,
    ops: Vec<(usize, ScopeStackOp)>,
    stack: &mut ScopeStack,
) -> Option<Vec<(usize, ScopeStackOp)>> {
    let mut named = Vec::with_capacity(ops.len());
    let mut start = 0;
    for (at, op) in ops {
        push_names(line, start..at, stack, &mut named);
        stack.apply(&op).ok()?;
        named.push((at, op));
        start = at;
    }
    push_names(line, start..line.len(), stack, &mut named);
    Some(named)
}

fn push_names(
    line: &str,
    range: Range<usize>,
    stack: &ScopeStack,
    ops: &mut Vec<(usize, ScopeStackOp)>,
) {
    let unnamed = |scope: &Scope| {
        let scope = scope.build_string();
        ["source", "meta", "variable.other"]
            .iter()
            .any(|plain| scope.starts_with(plain))
    };
    if range.is_empty() || !stack.as_slice().iter().all(unnamed) {
        return;
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut at = range.start;
    while let Some(first) = line[at..range.end].chars().next() {
        let same_kind =
            |c: char| is_word(c) == is_word(first) && c.is_whitespace() == first.is_whitespace();
        let rest = &line[at..range.end];
        let token = &rest[..rest.find(|c| !same_kind(c)).unwrap_or(rest.len())];
        let end = at + token.len();
        let scope = if is_word(first) {
            scope_by_spelling(token, line[end..].starts_with('('))
        } else if first.is_whitespace() {
            None
        } else {
            Some("punctuation")
        };
        if let Some(scope) = scope.and_then(|name| Scope::new(name).ok()) {
            ops.push((at, ScopeStackOp::Push(scope)));
            ops.push((end, ScopeStackOp::Pop(1)));
        }
        at = end;
    }
}

/// `WIRE_PING` is a constant; `MsgAlert`, and C's `u8`, are types; `toLongId(`
/// is a call. Go spells its exported constants like its types, so those pass
/// for types.
fn scope_by_spelling(word: &str, called: bool) -> Option<&'static str> {
    let is_c_int = matches!(
        word,
        "u8" | "u16" | "u32" | "u64" | "s8" | "s16" | "s32" | "s64"
    );
    if is_c_int {
        Some("storage.type")
    } else if word.starts_with(char::is_uppercase) && word.len() > 1 {
        let is_type = word.chars().any(char::is_lowercase);
        Some(if is_type {
            "support.type"
        } else {
            "constant.other"
        })
    } else if called && !word.starts_with(|c: char| c.is_numeric()) {
        Some("variable.function")
    } else {
        None
    }
}

impl Default for Highlighter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(code: &str) -> String {
        Highlighter::new().block(Some("c"), code)
    }

    #[test]
    fn names_types_and_constants_the_grammar_leaves_plain() {
        let html = c("if (type == WIRE_PING)\n\tf(ctx, u8, MsgAlert);\n");
        assert!(
            html.contains("<span class=\"hl-constant hl-other\">WIRE_PING</span>"),
            "{html}"
        );
        assert!(
            html.contains("<span class=\"hl-storage hl-type\">u8</span>"),
            "{html}"
        );
        assert!(
            html.contains("<span class=\"hl-support hl-type\">MsgAlert</span>"),
            "{html}"
        );
    }

    #[test]
    fn names_the_calls_and_operators_scala_leaves_plain() {
        let html = Highlighter::new().block(Some("scala"), "channels.filterNot(x) :+ channelId\n");
        assert!(
            html.contains("<span class=\"hl-variable hl-function\">filterNot</span>"),
            "{html}"
        );
        assert!(
            html.contains("<span class=\"hl-punctuation\">:+</span>"),
            "{html}"
        );
        assert!(!html.contains(">channels</span>"), "{html}");
    }

    #[test]
    fn leaves_strings_comments_and_variables_alone() {
        let html = c("/* WIRE_PING */ x = \"MsgAlert\"; peer = X;\n");
        for class in ["hl-constant hl-other", "hl-support hl-type"] {
            assert!(!html.contains(class), "{html}");
        }
    }

    #[test]
    fn closes_every_span_it_opens() {
        let html = c("static bool f(struct peer *peer)\n{\n\t/* cut short");
        assert_eq!(
            html.matches("<span").count(),
            html.matches("</span>").count(),
            "{html}"
        );
    }
}
