//! Minifies the site's JS and CSS. The readable sources live in `assets/`;
//! only the served copies are minified.

use oxc::{
    allocator::Allocator,
    codegen::{Codegen, CodegenOptions},
    diagnostics::{GraphicalReportHandler, GraphicalTheme},
    minifier::{Minifier, MinifierOptions},
    parser::Parser,
    span::SourceType,
};

/// Minifies an ES module. A script that does not parse is refused rather than
/// shipped broken.
pub fn js(src: &str) -> Result<String, String> {
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, src, SourceType::mjs()).parse();
    if let Some(e) = parsed.diagnostics.errors().next() {
        let mut report = String::new();
        let _ = GraphicalReportHandler::new_themed(GraphicalTheme::none()).render_report(
            &mut report,
            e.clone().with_source_code(src.to_owned()).as_ref(),
        );
        return Err(report);
    }
    let mut program = parsed.program;
    let minified = Minifier::new(MinifierOptions::default()).minify(&alloc, &mut program);
    Ok(Codegen::new()
        .with_options(CodegenOptions::minify())
        .with_scoping(minified.scoping)
        .build(&program)
        .code)
}

/// Minifies a stylesheet. A token-level minifier, not lightningcss: it keeps
/// string literals byte for byte, which the ASCII art in `content:` relies on.
pub fn css(src: &str) -> Result<String, String> {
    minifier::css::minify(src)
        .map(|m| m.to_string())
        .map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_module_keeps_its_imports_and_exports() {
        let out = js("import { now } from \"./today.js\";\n\
                      export function phaseAt(ms) { return now() - ms; }")
        .unwrap();
        assert!(out.contains("./today.js"), "{out}");
        assert!(out.contains("now"), "{out}");
        assert!(out.contains("phaseAt"), "{out}");
    }

    #[test]
    fn js_comments_and_whitespace_are_dropped() {
        let out = js("// A note for the reader.\nexport const answer = 40 + 2;\n").unwrap();
        assert!(!out.contains("note"), "{out}");
        assert!(out.len() < 30, "{out}");
    }

    #[test]
    fn js_that_does_not_parse_is_refused() {
        assert!(js("export const = 1;").is_err());
    }

    #[test]
    fn css_strings_keep_their_spaces() {
        let art = r#""  \\   |   /\A ""#;
        let out = css(&format!(
            "/* sun */\nheader::after {{\n    content: {art};\n}}\n"
        ))
        .unwrap();
        assert!(out.contains(art), "{out}");
        assert!(!out.contains("sun"), "{out}");
    }
}
