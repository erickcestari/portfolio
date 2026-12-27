//! The home page as plain text, for readers who `curl` it: the bio out of the
//! template, so there is one copy of it, and the post list.

use crate::{Post, SITE_URL};

/// Fits an 80-column terminal with room to spare.
const WIDTH: usize = 72;
const BIO_START: &str = "<div class=\"hero-text\">";

/// `{{moon}}` is left for the server, which knows what night it is.
pub fn render_home(home_tmpl: &str, posts: &[&Post]) -> Result<String, String> {
    let bio = home_tmpl
        .split_once(BIO_START)
        .and_then(|(_, rest)| rest.split_once("</div>"))
        .map(|(bio, _)| bio)
        .ok_or_else(|| format!("home.html has no {BIO_START} to take the bio from"))?;

    let mut out = String::from("\n{{moon}}\n\nERICK CESTARI\n\n");
    for paragraph in bio.split("</p>").map(text_of).filter(|p| !p.is_empty()) {
        out.push_str(&wrap(&paragraph));
        out.push_str("\n\n");
    }

    out.push_str("POSTS\n\n");
    for p in posts {
        out.push_str(&format!("{:03}  {}  {}\n", p.number, p.date, p.title));
        let tags = [&p.target, &p.bug, &p.status];
        let tags: Vec<&str> = tags
            .into_iter()
            .map(String::as_str)
            .filter(|t| !t.is_empty())
            .collect();
        if !tags.is_empty() {
            out.push_str(&format!("     {}\n", tags.join(", ")));
        }
        out.push_str(&format!("     {SITE_URL}/blog/{}/\n\n", p.slug));
    }

    out.push_str(&format!(
        "pgp   {SITE_URL}/pubkey.asc\nfeed  {SITE_URL}/blog/feed.xml\n\n"
    ));
    Ok(out)
}

/// The words of `html`, without its tags and on one line.
fn text_of(html: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            c if !in_tag => text.push(c),
            _ => {}
        }
    }
    let text = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn wrap(text: &str) -> String {
    let mut out = String::new();
    let mut column = 0;
    for word in text.split(' ') {
        let len = word.chars().count();
        if column > 0 && column + 1 + len > WIDTH {
            out.push('\n');
            column = 0;
        } else if column > 0 {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bio_comes_from_the_template_without_its_markup() {
        let tmpl = "<nav>Blog</nav><div class=\"hero-text\">\n <p>I maintain <a\n \
                    href=\"https://x.org\">Fuzz &amp; co</a>, too.</p>\n <p>Bye.</p> </div><p>no</p>";
        let text = render_home(tmpl, &[]).unwrap();
        assert!(
            text.contains("\n\nI maintain Fuzz & co, too.\n\nBye.\n\nPOSTS"),
            "{text}"
        );
        assert!(text.contains("{{moon}}"));
        assert!(!text.contains("Blog") && !text.contains("no\n"));
    }

    #[test]
    fn a_template_without_a_bio_is_refused() {
        assert!(render_home("<p>Hi</p>", &[]).is_err());
    }

    #[test]
    fn lines_wrap_at_the_width() {
        let text = wrap(&"word ".repeat(40));
        assert!(text.lines().count() > 1);
        assert!(text.lines().all(|l| l.chars().count() <= WIDTH), "{text}");
    }
}
