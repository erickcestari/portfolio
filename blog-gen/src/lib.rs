use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use pulldown_cmark::{
    html, CodeBlockKind, CowStr, Event, HeadingLevel, Options, Parser, Tag, TagEnd,
};

use sha2::{Digest, Sha256};

mod highlight;
mod imagesize;
mod minify;
mod plain;
mod randomart;
mod timeline;
use highlight::Highlighter;

const SITE_URL: &str = "https://erickcestari.dev";

/// The OpenPGP key served as `static/pubkey.asc`, as `gpg --show-keys` prints
/// it: the footer shows its key ID and copies the whole fingerprint. Update it
/// if the key is ever replaced.
const PGP_FINGERPRINT: &str = "39F3D7C48189D82E376E8D699EC822F60450C8E9";

/// Pages that are pure layout: no data to interpolate beyond the shared chrome.
const STATIC_PAGES: [&str; 2] = ["books.html", "honeypot.html"];

struct Post {
    slug: String,
    title: String,
    date: String,
    description: String,
    /// Post list columns: what was broken, how, and where it stands now
    /// ("fixed in v0.14.1", "open"). Empty for posts that are not findings.
    target: String,
    bugs: Vec<String>,
    status: String,
    /// Numbers of the BOLTs that define what broke, when there are any.
    bolts: Vec<u8>,
    /// Advisory details, shown when given: affected versions and CVE ids, as
    /// written in the frontmatter.
    affected: String,
    cves: Vec<String>,
    /// The day the finding was reported: the first date of the post's Timeline.
    reported: Option<String>,
    /// Bitcoin block height on the publication date.
    block: Option<u64>,
    /// Publication order, 1 for the oldest post.
    number: usize,
    /// The post's cover art, if the post directory ships one.
    cover: Option<Image>,
    /// The large copy of the cover that link previews show, if there is one.
    card: Option<Image>,
    html: String,
    toc: String,
    reading_time: u32,
}

impl Post {
    /// What the post is about: the target, the kinds of bug and the BOLTs.
    /// The status is apart, since it is grouped by state.
    fn topics(&self) -> Vec<String> {
        let target = Some(&self.target).filter(|t| !t.is_empty());
        target
            .into_iter()
            .chain(&self.bugs)
            .cloned()
            .chain(self.bolts.iter().map(|n| format!("BOLT {n}")))
            .collect()
    }
}

/// An image's file name, and its pixel size when `imagesize` reads the format,
/// so the page holds its room before it loads.
struct Image {
    file: String,
    size: Option<(u32, u32)>,
}

struct Heading {
    level: u8,
    id: String,
    text: String,
}

/// Renders `content/blog` and `templates` into `static`, and minifies `assets`
/// into it, relative to `root`. Returns the number of posts generated.
pub fn generate(root: &Path) -> Result<usize, String> {
    let content_dir = root.join("content/blog");
    let static_dir = root.join("static");
    let out_dir = static_dir.join("blog");
    let templates_dir = root.join("templates");

    let layout = Layout::load(&templates_dir)?;
    let post_tmpl = layout.template(&templates_dir, "post.html")?;
    let list_tmpl = layout.template(&templates_dir, "list.html")?;
    let home_tmpl = layout.template(&templates_dir, "home.html")?;

    let highlighter = Highlighter::new();

    let mut posts: Vec<(Post, Option<PathBuf>)> = Vec::new();
    let read_dir =
        fs::read_dir(&content_dir).map_err(|e| format!("read {}: {e}", content_dir.display()))?;
    for entry in read_dir.flatten() {
        let path = entry.path();
        let (md_path, asset_dir, default_slug) = if path.is_file() {
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let slug = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("post")
                .to_string();
            (path.clone(), None, slug)
        } else if path.is_dir() {
            let index = path.join("index.md");
            if !index.is_file() {
                continue;
            }
            let slug = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("post")
                .to_string();
            (index, Some(path.clone()), slug)
        } else {
            continue;
        };

        match parse_post(&md_path, &default_slug, asset_dir.as_deref(), &highlighter) {
            Ok(p) => posts.push((p, asset_dir)),
            Err(e) => {
                eprintln!("Skipping {}: {e}", md_path.display());
            }
        }
    }
    posts.sort_by(|a, b| b.0.date.cmp(&a.0.date));
    let total = posts.len();
    for (i, (post, _)) in posts.iter_mut().enumerate() {
        post.number = total - i;
    }

    fs::create_dir_all(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;

    // Newest first, so the next index down the list is the older post.
    for (i, (post, asset_dir)) in posts.iter().enumerate() {
        let newer = i.checked_sub(1).map(|j| &posts[j].0);
        let older = posts.get(i + 1).map(|(p, _)| p);
        let dir = out_dir.join(&post.slug);
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        write(
            &dir.join("index.html"),
            render_post(&post_tmpl, post, older, newer),
        )?;
        if let Some(src) = asset_dir {
            copy_assets(src, &dir)?;
        }
    }

    let bare_posts: Vec<&Post> = posts.iter().map(|(p, _)| p).collect();
    write(
        &out_dir.join("index.html"),
        render_post_list(&list_tmpl, &bare_posts),
    )?;
    write(
        &static_dir.join("index.html"),
        render_post_list(&home_tmpl, &bare_posts),
    )?;
    write(
        &static_dir.join("index.txt"),
        plain::render_home(&home_tmpl, &bare_posts)?,
    )?;
    write(
        &static_dir.join("404.html"),
        render_not_found(&layout.template(&templates_dir, "404.html")?, &bare_posts),
    )?;
    write(&out_dir.join("feed.xml"), render_atom(&bare_posts))?;
    write(&static_dir.join("sitemap.xml"), render_sitemap(&bare_posts))?;

    for page in STATIC_PAGES {
        write(
            &static_dir.join(page),
            layout.template(&templates_dir, page)?,
        )?;
    }

    minify_assets(&root.join("assets"), &static_dir)?;

    Ok(posts.len())
}

const DOCTYPE: &str = "<!DOCTYPE html>\n";

/// The chrome shared by every page, injected wherever a template says
/// `{{header}}` / `{{footer}}`, plus the note for readers of the source.
struct Layout {
    source_note: String,
    header: String,
    footer: String,
}

impl Layout {
    fn load(templates_dir: &Path) -> Result<Self, String> {
        let partials = templates_dir.join("partials");
        Ok(Layout {
            source_note: read(&partials.join("source-note.html"))?,
            header: read(&partials.join("header.html"))?,
            footer: render_footer(&read(&partials.join("footer.html"))?),
        })
    }

    /// Reads a template and wraps it in the shared chrome. Trailing newlines are
    /// trimmed so a partial's own newline is the only one at the seam.
    fn template(&self, templates_dir: &Path, name: &str) -> Result<String, String> {
        let tmpl = read(&templates_dir.join(name))?;
        let Some(body) = tmpl.strip_prefix(DOCTYPE) else {
            return Err(format!("{name}: must start with {DOCTYPE:?}"));
        };
        // The note goes first, so view-source opens on it.
        Ok(format!("{DOCTYPE}{}{body}", self.source_note)
            .replace("{{header}}", self.header.trim_end())
            .replace("{{footer}}", self.footer.trim_end()))
    }
}

/// Fills in the fingerprint and key ID of the site's PGP key.
fn render_footer(tmpl: &str) -> String {
    tmpl.replace("{{pgp_fingerprint}}", PGP_FINGERPRINT)
        .replace(
            "{{pgp_keyid}}",
            &PGP_FINGERPRINT[PGP_FINGERPRINT.len() - 16..],
        )
}

/// A post's randomart, drawn from the SHA-256 of its slug: titles get edited,
/// the slug is the post's identity.
fn post_stamp(p: &Post) -> String {
    let digest = Sha256::digest(p.slug.as_bytes());
    randomart::draw(&digest, &format!("POST {:03}", p.number), "SHA256")
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn write(path: &Path, contents: String) -> Result<(), String> {
    fs::write(path, contents).map_err(|e| format!("write {}: {e}", path.display()))
}

fn parse_post(
    path: &Path,
    default_slug: &str,
    asset_dir: Option<&Path>,
    hl: &Highlighter,
) -> Result<Post, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut post = parse_source(&raw, default_slug, hl)?;
    post.cover = asset_dir.and_then(|dir| find_image(dir, "cover"));
    post.card = asset_dir.and_then(|dir| find_image(dir, "card"));
    Ok(post)
}

/// The post as written; its images are found by `parse_post`.
fn parse_source(raw: &str, default_slug: &str, hl: &Highlighter) -> Result<Post, String> {
    let (meta, body) = split_frontmatter(raw);

    let mut title = String::new();
    let mut date = String::new();
    let mut description = String::new();
    let mut slug = default_slug.to_string();
    let mut target = String::new();
    let mut bugs = Vec::new();
    let mut bolts = Vec::new();
    let mut status = String::new();
    let mut affected = String::new();
    let mut cves = Vec::new();
    let mut block = None;

    for line in meta.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match key {
            "title" => title = val,
            "date" => date = val,
            "description" => description = val,
            "slug" => slug = val,
            "target" => target = val,
            "bug" => bugs = comma_list(&val),
            "bolt" => {
                bolts = comma_list(&val)
                    .iter()
                    .map(|n| n.parse::<u8>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| format!("frontmatter bolt is not a list of numbers: {val:?}"))?;
            }
            "status" => status = val,
            "affected" => affected = val,
            "cve" => cves = comma_list(&val),
            "block" => {
                let height = val
                    .parse::<u64>()
                    .map_err(|_| format!("frontmatter block is not a height: {val:?}"))?;
                block = Some(height);
            }
            _ => {}
        }
    }

    if title.is_empty() {
        return Err("missing frontmatter: title".into());
    }
    if date.is_empty() {
        return Err("missing frontmatter: date".into());
    }

    let (html_out, headings) = render_markdown(body, hl);
    let reported = timeline::first_date(&html_out).map(str::to_string);
    let toc = render_toc(&headings);
    let reading_time = estimate_reading_minutes(body);

    Ok(Post {
        slug,
        title,
        date,
        description,
        target,
        bugs,
        status,
        bolts,
        affected,
        cves,
        reported,
        block,
        number: 0,
        cover: None,
        card: None,
        html: html_out,
        toc,
        reading_time,
    })
}

/// The items of a frontmatter value like "OOM, DoS".
fn comma_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// The image in a post's directory named `{role}.*` or `*-{role}.*`;
/// `copy_assets` already ships it next to the rendered page.
fn find_image(dir: &Path, role: &str) -> Option<Image> {
    const IMAGE_EXTS: [&str; 6] = ["png", "jpg", "jpeg", "webp", "avif", "gif"];

    let mut names: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_file())
        .filter_map(|e| {
            let path = e.path();
            let ext = path.extension()?.to_str()?.to_ascii_lowercase();
            if !IMAGE_EXTS.contains(&ext.as_str()) {
                return None;
            }
            let stem = path.file_stem()?.to_str()?;
            let matches = stem == role || stem.ends_with(&format!("-{role}"));
            matches.then(|| path.file_name()?.to_str().map(str::to_string))?
        })
        .collect();

    // Directory order is arbitrary; sort so a second match never flips the pick.
    names.sort();
    let file = names.into_iter().next()?;
    let size = fs::read(dir.join(&file))
        .ok()
        .and_then(|bytes| imagesize::size(&bytes));
    Some(Image { file, size })
}

fn estimate_reading_minutes(body: &str) -> u32 {
    let words = body.split_whitespace().count() as u32;
    ((words as f32) / 220.0).ceil().max(1.0) as u32
}

fn render_markdown(body: &str, hl: &Highlighter) -> (String, Vec<Heading>) {
    let mut options = Options::empty();
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_FOOTNOTES);

    let events: Vec<Event> = Parser::new_ext(body, options).collect();

    let mut headings: Vec<Heading> = Vec::new();
    let mut heading_ids: Vec<Option<String>> = vec![None; events.len()];
    let mut seen_ids: HashMap<String, u32> = HashMap::new();

    let mut i = 0;
    while i < events.len() {
        if let Event::Start(Tag::Heading { level, .. }) = &events[i] {
            let level_u8 = heading_level_u8(*level);
            let mut text = String::new();
            let mut j = i + 1;
            while j < events.len() {
                match &events[j] {
                    Event::End(TagEnd::Heading(_)) => break,
                    Event::Text(t) => text.push_str(t),
                    Event::Code(t) => text.push_str(t),
                    _ => {}
                }
                j += 1;
            }
            let slug = slugify(&text);
            let id = uniquify(&mut seen_ids, slug);
            heading_ids[i] = Some(id.clone());
            headings.push(Heading {
                level: level_u8,
                id,
                text,
            });
            i = j + 1;
        } else {
            i += 1;
        }
    }

    let rewritten: Vec<Event> = events
        .into_iter()
        .enumerate()
        .map(|(idx, ev)| match (heading_ids[idx].take(), ev) {
            (
                Some(new_id),
                Event::Start(Tag::Heading {
                    level,
                    classes,
                    attrs,
                    ..
                }),
            ) => Event::Start(Tag::Heading {
                level,
                id: Some(CowStr::Boxed(new_id.into_boxed_str())),
                classes,
                attrs,
            }),
            (_, ev) => ev,
        })
        .collect();

    let mut html_out = String::new();
    html::push_html(
        &mut html_out,
        highlight_code_blocks(rewritten, hl).into_iter(),
    );
    (
        timeline::render(&wrap_images_in_figures(&html_out)),
        headings,
    )
}

/// Swaps each fenced block for pre-highlighted HTML, so pulldown-cmark's own
/// (unstyled) code-block rendering never runs.
fn highlight_code_blocks<'a>(events: Vec<Event<'a>>, hl: &Highlighter) -> Vec<Event<'a>> {
    let mut out = Vec::with_capacity(events.len());
    // Set while inside a fence: the language, and the source collected so far.
    let mut fence: Option<(Option<String>, String)> = None;

    for ev in events {
        match ev {
            Event::Start(Tag::CodeBlock(kind)) => {
                fence = Some((fence_language(&kind), String::new()));
            }
            Event::Text(text) => match fence.as_mut() {
                Some((_, code)) => code.push_str(&text),
                None => out.push(Event::Text(text)),
            },
            Event::End(TagEnd::CodeBlock) => match fence.take() {
                Some((lang, code)) => {
                    let html = hl.block(lang.as_deref(), &code);
                    out.push(Event::Html(CowStr::Boxed(html.into_boxed_str())));
                }
                None => out.push(Event::End(TagEnd::CodeBlock)),
            },
            other => out.push(other),
        }
    }
    out
}

/// ```` ```rust,ignore ```` -> `Some("rust")`; a bare or indented fence -> `None`.
fn fence_language(kind: &CodeBlockKind) -> Option<String> {
    let CodeBlockKind::Fenced(info) = kind else {
        return None;
    };
    let token = info
        .split(|c: char| c == ',' || c.is_whitespace())
        .next()
        .unwrap_or("");
    (!token.is_empty()).then(|| token.to_ascii_lowercase())
}

fn wrap_images_in_figures(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0;
    let bytes = html.as_bytes();
    while cursor < bytes.len() {
        let Some(rel) = html[cursor..].find("<p><img ") else {
            out.push_str(&html[cursor..]);
            break;
        };
        let p_start = cursor + rel;
        let inner_start = p_start + "<p>".len();
        let Some(p_end_rel) = html[inner_start..].find("</p>") else {
            out.push_str(&html[cursor..]);
            break;
        };
        let inner_end = inner_start + p_end_rel;
        let p_end = inner_end + "</p>".len();
        let inner = &html[inner_start..inner_end];

        if inner.starts_with("<img ") && inner.ends_with("/>") && !inner[5..].contains('<') {
            if let Some(alt) = extract_alt_attr(inner) {
                out.push_str(&html[cursor..p_start]);
                out.push_str("<figure>\n");
                out.push_str(inner);
                out.push_str("\n<figcaption>");
                out.push_str(&alt);
                out.push_str("</figcaption>\n</figure>");
                cursor = p_end;
                continue;
            }
        }
        out.push_str(&html[cursor..p_end]);
        cursor = p_end;
    }
    out
}

fn extract_alt_attr(img_tag: &str) -> Option<String> {
    let marker = " alt=\"";
    let start = img_tag.find(marker)? + marker.len();
    let rest = &img_tag[start..];
    let end = rest.find('"')?;
    let alt = &rest[..end];
    if alt.is_empty() {
        None
    } else {
        Some(alt.to_string())
    }
}

fn heading_level_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_dash = false;
    for c in s.chars() {
        let lc = c.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            out.push(lc);
            pending_dash = false;
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        out.push_str("heading");
    }
    out
}

fn uniquify(seen: &mut HashMap<String, u32>, base: String) -> String {
    let count = seen.entry(base.clone()).or_insert(0);
    *count += 1;
    if *count == 1 {
        base
    } else {
        format!("{}-{}", base, *count - 1)
    }
}

fn render_toc(headings: &[Heading]) -> String {
    let items: Vec<&Heading> = headings
        .iter()
        .filter(|h| h.level == 2 || h.level == 3)
        .collect();
    if items.len() < 2 {
        return String::new();
    }
    let mut out = String::from(
        "<nav class=\"toc\" aria-label=\"table of contents\">\n  <details open>\n    <summary>contents</summary>\n    <ul>\n",
    );
    for h in &items {
        out.push_str(&format!(
            "      <li class=\"toc-h{}\"><a href=\"#{}\">{}</a></li>\n",
            h.level,
            h.id,
            escape_html(&h.text)
        ));
    }
    out.push_str("    </ul>\n  </details>\n</nav>\n");
    out
}

fn split_frontmatter(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let rest = match trimmed.strip_prefix("---\n") {
        Some(r) => r,
        None => match trimmed.strip_prefix("---\r\n") {
            Some(r) => r,
            None => return ("", raw),
        },
    };
    if let Some(end) = rest.find("\n---") {
        let meta = &rest[..end];
        let after = &rest[end + 4..];
        let body = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after);
        return (meta, body);
    }
    ("", raw)
}

/// "2026-07-04" -> "July 4, 2026"; anything unparseable passes through as-is.
fn humanize_date(iso: &str) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let mut parts = iso.splitn(3, '-');
    let (Some(year), Some(month), Some(day)) = (parts.next(), parts.next(), parts.next()) else {
        return iso.to_string();
    };
    let month_name = month
        .parse::<usize>()
        .ok()
        .filter(|m| (1..=12).contains(m))
        .map(|m| MONTHS[m - 1]);
    match month_name {
        Some(m) => format!("{} {}, {}", m, day.trim_start_matches('0'), year),
        None => iso.to_string(),
    }
}

/// Site-absolute path to a post's image, e.g. `/blog/my-post/my-post-cover.webp`.
fn image_path(p: &Post, image: &Image) -> String {
    format!("/blog/{}/{}", p.slug, image.file)
}

/// The `src`, empty `alt` and, when known, size attributes of a post's image.
fn image_attrs(p: &Post, image: &Image) -> String {
    let size = image.size.map_or(String::new(), |(w, h)| {
        format!(" width=\"{w}\" height=\"{h}\"")
    });
    format!("src=\"{}\" alt=\"\"{size}", image_path(p, image))
}

/// 969369 -> "969,369", the way block explorers print heights.
fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Whether a finding is closed: "fixed" or "open". The post list and the
/// advisory box both colour by it, and the post list filters on it.
fn status_state(status: &str) -> &'static str {
    if status.starts_with("fixed") {
        "fixed"
    } else {
        "open"
    }
}

/// A finding at a glance, for the reader who only needs to know whether they
/// are affected: what broke, how, where it stands, and the disclosure dates.
/// Empty for posts that are not findings.
fn render_advisory(p: &Post) -> String {
    if p.target.is_empty() && p.status.is_empty() {
        return String::new();
    }
    let mut rows: Vec<(&str, String)> = Vec::new();
    if !p.target.is_empty() {
        rows.push(("target", escape_html(&p.target)));
    }
    if !p.bugs.is_empty() {
        rows.push(("issue", escape_html(&p.bugs.join(", "))));
    }
    if !p.bolts.is_empty() {
        let numbers: Vec<String> = p.bolts.iter().map(u8::to_string).collect();
        rows.push(("bolt", numbers.join(", ")));
    }
    if !p.affected.is_empty() {
        rows.push(("affected", escape_html(&p.affected)));
    }
    if !p.status.is_empty() {
        rows.push((
            "status",
            format!(
                "<span class=\"is-{}\">{}</span>",
                status_state(&p.status),
                escape_html(&p.status)
            ),
        ));
    }
    if !p.cves.is_empty() {
        let links: Vec<String> = p
            .cves
            .iter()
            .map(|id| {
                let id = escape_html(id);
                format!("<a href=\"https://www.cve.org/CVERecord?id={id}\">{id}</a>")
            })
            .collect();
        rows.push(("cve", links.join(", ")));
    }
    if let Some(reported) = &p.reported {
        rows.push(("reported", escape_html(reported)));
    }
    let embargo = p
        .reported
        .as_deref()
        .and_then(|r| Some(timeline::days_from_iso(&p.date)? - timeline::days_from_iso(r)?))
        .map_or(String::new(), |days| {
            format!(" <span class=\"advisory-gap\">({days} days later)</span>")
        });
    rows.push(("disclosed", format!("{}{embargo}", escape_html(&p.date))));

    let items: String = rows
        .iter()
        .map(|(key, value)| format!("<div><dt>{key}</dt><dd>{value}</dd></div>"))
        .collect();
    format!("<dl class=\"advisory\">{items}</dl>")
}

/// Links to the posts on either side, older on the left like a timeline.
fn render_post_nav(older: Option<&Post>, newer: Option<&Post>) -> String {
    if older.is_none() && newer.is_none() {
        return String::new();
    }
    let link = |p: &Post, rel: &str, label: &str| {
        format!(
            "<a class=\"post-nav-{rel}\" rel=\"{rel}\" href=\"/blog/{slug}/\"><span class=\"post-nav-label\">{label}</span>{title}</a>",
            slug = p.slug,
            title = escape_html(&p.title),
        )
    };
    format!(
        "<nav class=\"post-nav\" aria-label=\"More posts\">{}{}</nav>",
        older.map_or(String::new(), |p| link(p, "prev", "&lt;- older")),
        newer.map_or(String::new(), |p| link(p, "next", "newer -&gt;")),
    )
}

fn render_post(tmpl: &str, p: &Post, older: Option<&Post>, newer: Option<&Post>) -> String {
    let block = p.block.map_or(String::new(), |h| {
        format!(
            "<span class=\"block-height\"><a href=\"https://mempool.space/block/{h}\">block {}</a></span>",
            group_thousands(h)
        )
    });
    // Decorative: the title right below it already names the post. Its size,
    // when known, holds its room at its own shape; the wrapper is what post.js
    // pads onto the baseline grid.
    let cover_tag = p.cover.as_ref().map_or(String::new(), |cover| {
        format!(
            "<div class=\"post-cover\"><img {} fetchpriority=\"high\" decoding=\"async\"></div>",
            image_attrs(p, cover)
        )
    });
    // Link previews take the large copy, else the cover, else the portrait.
    let card = p.card.as_ref().or(p.cover.as_ref());
    let og_image = card.map_or_else(
        || format!("{SITE_URL}/profile.webp"),
        |image| format!("{SITE_URL}{}", image_path(p, image)),
    );
    let twitter_card = if card.is_some() {
        "summary_large_image"
    } else {
        "summary"
    };

    tmpl.replace("{{cover}}", &cover_tag)
        .replace("{{og_image}}", &og_image)
        .replace("{{twitter_card}}", twitter_card)
        .replace("{{title}}", &escape_html(&p.title))
        .replace("{{date_iso}}", &escape_html(&p.date))
        .replace("{{date}}", &escape_html(&humanize_date(&p.date)))
        .replace("{{description}}", &escape_html(&p.description))
        .replace("{{slug}}", &p.slug)
        .replace("{{url}}", &format!("{}/blog/{}/", SITE_URL, p.slug))
        .replace("{{block}}", &block)
        .replace("{{advisory}}", &render_advisory(p))
        .replace("{{post_nav}}", &render_post_nav(older, newer))
        .replace("{{toc}}", &p.toc)
        .replace("{{reading_time}}", &p.reading_time.to_string())
        .replace("{{stamp}}", &escape_html(&post_stamp(p)))
        .replace("{{content}}", &p.html)
}

/// One row per post, newest first, numbered in publication order like entries
/// in an advisory log: what broke, how, where it stands, and when.
fn render_post_list(tmpl: &str, posts: &[&Post]) -> String {
    let mut rows = String::from("<ol class=\"post-list\">\n");
    for p in posts {
        let mut tags: Vec<String> = p
            .topics()
            .iter()
            .map(|t| {
                let t = escape_html(t);
                format!("<span class=\"post-list-tag\" data-tag=\"{t}\">{t}</span>")
            })
            .collect();
        if !p.status.is_empty() {
            // Filtered by state, so "fixed in v0.14.1" and "fixed in v25.09" group.
            let state = status_state(&p.status);
            tags.push(format!(
                "<span class=\"post-list-tag post-list-status is-{state}\" data-tag=\"{state}\">{}</span>",
                escape_html(&p.status)
            ));
        }
        let block = p.block.map_or(String::new(), |h| {
            format!(
                "\n                    <span class=\"post-list-block\">block {}</span>",
                group_thousands(h)
            )
        });
        // Decorative, as on the post itself: the title beside it names the post.
        let cover = p.cover.as_ref().map_or(String::new(), |image| {
            format!(
                "\n                    <img class=\"post-list-cover\" {} loading=\"lazy\">",
                image_attrs(p, image)
            )
        });
        rows.push_str(&format!(
            "                <li class=\"post-list-row\">
                    <span class=\"post-list-no\">{number:03}</span>
                    <a class=\"post-list-title\" href=\"/blog/{slug}/\">{title}</a>
                    <span class=\"post-list-tags\">{tags}</span>
                    <time class=\"post-list-date\" datetime=\"{date}\">{date}</time>{block}{cover}
                </li>\n",
            slug = p.slug,
            number = p.number,
            title = escape_html(&p.title),
            tags = tags.join(""),
            date = escape_html(&p.date),
        ));
    }
    rows.push_str("            </ol>");
    tmpl.replace("{{items}}", &rows)
}

/// The 404 page, given every post as a link for its "did you mean" guess, with
/// its block's height for a visitor who asks for that block.
fn render_not_found(tmpl: &str, posts: &[&Post]) -> String {
    let links: String = posts
        .iter()
        .map(|p| {
            let block = p
                .block
                .map_or(String::new(), |h| format!(" data-block=\"{h}\""));
            format!(
                "<a href=\"/blog/{}/\"{block}>{}</a>\n",
                p.slug,
                escape_html(&p.title)
            )
        })
        .collect();
    tmpl.replace("{{known_posts}}", &links)
}

fn render_atom(posts: &[&Post]) -> String {
    let updated = posts
        .first()
        .map(|p| format!("{}T00:00:00Z", p.date))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());

    let mut entries = String::new();
    for p in posts {
        entries.push_str(&format!(
            "  <entry>\n    <title>{title}</title>\n    <link href=\"{site}/blog/{slug}/\"/>\n    <id>{site}/blog/{slug}/</id>\n    <updated>{date}T00:00:00Z</updated>\n    <summary>{desc}</summary>\n  </entry>\n",
            title = escape_html(&p.title),
            site = SITE_URL,
            slug = p.slug,
            date = p.date,
            desc = escape_html(&p.description),
        ));
    }

    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\">\n  <title>erickcestari.dev</title>\n  <link href=\"{site}/blog/feed.xml\" rel=\"self\"/>\n  <link href=\"{site}/blog\"/>\n  <id>{site}/blog</id>\n  <updated>{updated}</updated>\n{entries}</feed>\n",
        site = SITE_URL,
        updated = updated,
        entries = entries,
    )
}

fn render_sitemap(posts: &[&Post]) -> String {
    let mut urls = String::from(
        "  <url>\n    <loc>https://erickcestari.dev/</loc>\n    <priority>1.0</priority>\n  </url>\n  <url>\n    <loc>https://erickcestari.dev/blog</loc>\n    <priority>0.8</priority>\n  </url>\n  <url>\n    <loc>https://erickcestari.dev/books</loc>\n    <priority>0.7</priority>\n  </url>\n  <url>\n    <loc>https://erickcestari.dev/honeypot</loc>\n    <priority>0.3</priority>\n  </url>\n",
    );
    for p in posts {
        urls.push_str(&format!(
            "  <url>\n    <loc>{}/blog/{}/</loc>\n    <priority>0.6</priority>\n  </url>\n",
            SITE_URL, p.slug
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n{}</urlset>\n",
        urls
    )
}

fn copy_assets(src: &Path, dst: &Path) -> Result<(), String> {
    let read_dir = fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if name == "index.md" || name.ends_with(".md") {
            continue;
        }
        let out = dst.join(name);
        fs::copy(&path, &out)
            .map_err(|e| format!("copy {} -> {}: {e}", path.display(), out.display()))?;
    }
    Ok(())
}

/// Writes a minified copy of each JS and CSS file under `src` to the same
/// path under `dst`.
fn minify_assets(src: &Path, dst: &Path) -> Result<(), String> {
    let read_dir = fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    for entry in read_dir.flatten() {
        let path = entry.path();
        let out = dst.join(entry.file_name());
        if path.is_dir() {
            fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            minify_assets(&path, &out)?;
            continue;
        }
        let source = read(&path)?;
        let minified = match path.extension().and_then(|e| e.to_str()) {
            Some("js") => minify::js(&source),
            Some("css") => minify::css(&source),
            _ => Err("only .js and .css belong in assets/; put the rest in static/".into()),
        }
        .map_err(|e| format!("{}: {e}", path.display()))?;
        write(&out, minified)?;
    }
    Ok(())
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(source: &str) -> Result<Post, String> {
        parse_source(source, "slug", &Highlighter::new())
    }

    const FINDING: &str = "---\ntitle: Crashing a <node>\ndate: 2026-09-30\n\
target: eclair\nbug: OOM, DoS\nbolt: 1, 2\nstatus: fixed in v0.14.1\nblock: 969369\n---\nBody.\n";

    #[test]
    fn a_cover_holds_its_own_size() {
        let mut p = post(FINDING).unwrap();
        p.cover = Some(Image {
            file: "c-cover.jpg".into(),
            size: Some((1734, 907)),
        });
        let html = render_post("{{cover}}", &p, None, None);
        assert!(html.contains(
            "<img src=\"/blog/slug/c-cover.jpg\" alt=\"\" width=\"1734\" height=\"907\""
        ));

        p.cover.as_mut().unwrap().size = None;
        let html = render_post("{{cover}}", &p, None, None);
        assert!(html.contains("<img src=\"/blog/slug/c-cover.jpg\" alt=\"\" fetchpriority"));
    }

    #[test]
    fn link_previews_prefer_the_card_to_the_cover() {
        let image = |file: &str| {
            Some(Image {
                file: file.into(),
                size: None,
            })
        };
        let mut p = post(FINDING).unwrap();
        p.cover = image("c-cover.webp");
        assert!(render_post("{{og_image}}", &p, None, None).ends_with("/blog/slug/c-cover.webp"));
        p.card = image("c-card.png");
        assert!(render_post("{{og_image}}", &p, None, None).ends_with("/blog/slug/c-card.png"));
    }

    #[test]
    fn a_post_list_row_shows_the_cover() {
        let mut p = post(FINDING).unwrap();
        assert!(!render_post_list("{{items}}", &[&p]).contains("<img"));
        p.cover = Some(Image {
            file: "c-cover.webp".into(),
            size: Some((800, 494)),
        });
        assert!(render_post_list("{{items}}", &[&p]).contains(
            "<img class=\"post-list-cover\" src=\"/blog/slug/c-cover.webp\" alt=\"\" width=\"800\" height=\"494\" loading=\"lazy\">"
        ));
    }

    #[test]
    fn heights_are_grouped_by_thousands() {
        assert_eq!(group_thousands(0), "0");
        assert_eq!(group_thousands(999), "999");
        assert_eq!(group_thousands(1_000), "1,000");
        assert_eq!(group_thousands(969_369), "969,369");
        assert_eq!(group_thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn post_list_fields_come_from_the_frontmatter() {
        let p = post(FINDING).unwrap();
        assert_eq!(p.target, "eclair");
        assert_eq!(p.bugs, ["OOM", "DoS"]);
        assert_eq!(p.bolts, [1, 2]);
        assert_eq!(p.status, "fixed in v0.14.1");
        assert_eq!(p.block, Some(969_369));
    }

    #[test]
    fn a_block_that_is_not_a_height_is_refused() {
        let bad = FINDING.replace("block: 969369", "block: soon");
        let Err(e) = post(&bad) else {
            panic!("a non-numeric block must be refused");
        };
        assert!(e.contains("block"));
    }

    #[test]
    fn a_bolt_that_is_not_a_number_is_refused() {
        let bad = FINDING.replace("bolt: 1, 2", "bolt: 1, two");
        let Err(e) = post(&bad) else {
            panic!("a non-numeric bolt must be refused");
        };
        assert!(e.contains("bolt"));
    }

    #[test]
    fn a_post_list_row_shows_number_findings_and_block() {
        let mut p = post(FINDING).unwrap();
        p.number = 4;
        let html = render_post_list("{{items}}", &[&p]);
        assert!(html.contains("<span class=\"post-list-no\">004</span>"));
        assert!(html.contains(
            "<a class=\"post-list-title\" href=\"/blog/slug/\">Crashing a &lt;node&gt;</a>"
        ));
        assert!(html.contains("data-tag=\"eclair\">eclair</span>"));
        assert!(html.contains("data-tag=\"OOM\">OOM</span>"));
        assert!(html.contains("data-tag=\"DoS\">DoS</span>"));
        assert!(html.contains("data-tag=\"BOLT 2\">BOLT 2</span>"));
        assert!(html.contains("post-list-status is-fixed\" data-tag=\"fixed\">fixed in v0.14.1"));
        assert!(html.contains("<span class=\"post-list-block\">block 969,369<"));
    }

    #[test]
    fn an_essay_row_has_no_status_or_block() {
        let p = post("---\ntitle: Notes\ndate: 2026-01-01\n---\nBody.\n").unwrap();
        let html = render_post_list("{{items}}", &[&p]);
        assert!(html.contains("<span class=\"post-list-tags\"></span>"));
        assert!(!html.contains("post-list-status"));
        assert!(!html.contains("post-list-block"));
    }

    const DISCLOSED: &str = "---\ntitle: Crashing a node\ndate: 2026-09-30\n\
target: eclair\nbug: OOM, DoS\nbolt: 1, 2\nstatus: fixed in v0.14.1\n---\nBody.\n\n## Timeline\n\n\
- **2026-07-04:** Reported privately.\n- **2026-09-30:** Public disclosure.\n";

    #[test]
    fn the_advisory_dates_the_report_from_the_timeline() {
        let p = post(DISCLOSED).unwrap();
        assert_eq!(p.reported.as_deref(), Some("2026-07-04"));
        let html = render_advisory(&p);
        assert!(html.contains("<dt>target</dt><dd>eclair</dd>"));
        assert!(html.contains("<dt>issue</dt><dd>OOM, DoS</dd>"));
        assert!(html.contains("<dt>bolt</dt><dd>1, 2</dd>"));
        assert!(html.contains("<dd><span class=\"is-fixed\">fixed in v0.14.1</span></dd>"));
        assert!(html.contains("<dt>reported</dt><dd>2026-07-04</dd>"));
        assert!(html.contains("2026-09-30 <span class=\"advisory-gap\">(88 days later)</span>"));
    }

    #[test]
    fn the_advisory_shows_affected_and_cves_only_when_given() {
        let plain = render_advisory(&post(DISCLOSED).unwrap());
        assert!(!plain.contains("affected") && !plain.contains("cve"));

        let detailed = DISCLOSED.replace(
            "status:",
            "affected: < v0.14.1\ncve: CVE-2026-0001, CVE-2026-0002\nstatus:",
        );
        let html = render_advisory(&post(&detailed).unwrap());
        assert!(html.contains("<dt>affected</dt><dd>&lt; v0.14.1</dd>"));
        assert!(html.contains("?id=CVE-2026-0001\">CVE-2026-0001</a>, <a"));
    }

    #[test]
    fn an_essay_gets_no_advisory() {
        let p = post("---\ntitle: Notes\ndate: 2026-01-01\n---\nBody.\n").unwrap();
        assert_eq!(render_advisory(&p), "");
    }

    #[test]
    fn a_post_links_its_neighbours_older_first() {
        let mut older = post(FINDING).unwrap();
        older.slug = "older".into();
        let mut newer = post(FINDING).unwrap();
        newer.slug = "newer".into();
        let nav = render_post_nav(Some(&older), Some(&newer));
        let prev = nav.find("rel=\"prev\" href=\"/blog/older/\"").unwrap();
        let next = nav.find("rel=\"next\" href=\"/blog/newer/\"").unwrap();
        assert!(prev < next);
        assert_eq!(render_post_nav(None, None), "");
    }

    #[test]
    fn the_404_lists_every_post_for_its_guess() {
        let mut p = post(FINDING).unwrap();
        p.slug = "eclair-oom".into();
        let html = render_not_found("<template>{{known_posts}}</template>", &[&p]);
        assert!(html.contains(
            "<a href=\"/blog/eclair-oom/\" data-block=\"969369\">Crashing a &lt;node&gt;</a>"
        ));
    }

    #[test]
    fn the_footer_shows_the_key_id() {
        let html = render_footer("{{pgp_fingerprint}} 0x{{pgp_keyid}}");
        assert_eq!(
            html,
            "39F3D7C48189D82E376E8D699EC822F60450C8E9 0x9EC822F60450C8E9"
        );
    }

    #[test]
    fn each_post_gets_its_own_stamp() {
        let mut a = post(FINDING).unwrap();
        a.number = 4;
        let mut b = post(FINDING).unwrap();
        b.slug = "another-slug".into();
        assert!(post_stamp(&a).starts_with("+---[POST 004]----+"));
        assert_ne!(post_stamp(&a), post_stamp(&b));
    }

    #[test]
    fn a_template_without_the_doctype_is_refused() {
        let dir = std::env::temp_dir().join(format!("blog-gen-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("bare.html"), "<html></html>").unwrap();
        let layout = Layout {
            source_note: String::new(),
            header: String::new(),
            footer: String::new(),
        };
        let result = layout.template(&dir, "bare.html");
        fs::remove_dir_all(&dir).unwrap();
        assert!(result.unwrap_err().contains("must start with"));
    }

    #[test]
    fn anything_but_fixed_is_marked_open() {
        let open = FINDING.replace("status: fixed in v0.14.1", "status: open");
        let html = render_post_list("{{items}}", &[&post(&open).unwrap()]);
        assert!(html.contains("post-list-status is-open\" data-tag=\"open\">open"));
    }
}
