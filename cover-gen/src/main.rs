//! Turns a generated image into a post's `-cover.webp` and `-card.png`.
//!
//! Image models get the style of `prompts/blog-cover-prompt-1bit.md` almost
//! right: the pixel blocks drift, the edges are blurred and the colors are off.
//! This reads one value per block and redraws the picture, the frame and the
//! static on an exact grid.

mod grid;

use std::{
    error::Error,
    fs::{self, File},
    io::BufWriter,
    path::Path,
    process::ExitCode,
};

use grid::Gray;
use image::{imageops, RgbImage};

/// The whole image, in blocks.
const WIDTH: usize = 400;
const HEIGHT: usize = 247;
/// Static around the frame, in blocks.
const BAND: usize = 20;
/// The picture inside the frame, in blocks.
const PICTURE_WIDTH: usize = WIDTH - 2 * BAND - 2;
const PICTURE_HEIGHT: usize = HEIGHT - 2 * BAND - 2;
/// Pixels per block in each file.
const CARD_SCALE: usize = 8;
const COVER_SCALE: usize = 2;

const BLACK: u8 = 0;
const BONE: u8 = 1;
const VIOLET: u8 = 2;
const ORANGE: u8 = 3;
const PALETTE: [[u8; 3]; 4] = [
    [0x12, 0x0D, 0x1A],
    [0xEC, 0xE6, 0xDC],
    [0x54, 0x42, 0x9F],
    [0xFF, 0x6B, 0x35],
];
/// Brightness halfway between black and bone.
const THRESHOLD: f64 = 122.0;

const USAGE: &str = "usage: cover-gen <image> <slug> <name> \
                     [--keep-x left|center|right] [--keep-y top|center|bottom]";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The side of the picture to keep when it is larger than the frame.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Keep {
    Start,
    Center,
    End,
}

impl Keep {
    /// How many of the `extra` blocks to cut before the part that is kept.
    fn cut_before(self, extra: usize) -> usize {
        match self {
            Keep::Start => 0,
            Keep::Center => extra / 2,
            Keep::End => extra,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Args {
    image: String,
    slug: String,
    name: String,
    keep_x: Keep,
    keep_y: Keep,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Option<Args> {
    let (mut keep_x, mut keep_y) = (Keep::Center, Keep::Center);
    let mut positional = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--keep-x" => {
                keep_x = match args.next()?.as_str() {
                    "left" => Keep::Start,
                    "center" => Keep::Center,
                    "right" => Keep::End,
                    _ => return None,
                }
            }
            "--keep-y" => {
                keep_y = match args.next()?.as_str() {
                    "top" => Keep::Start,
                    "center" => Keep::Center,
                    "bottom" => Keep::End,
                    _ => return None,
                }
            }
            flag if flag.starts_with('-') => return None,
            _ => positional.push(arg),
        }
    }
    let [image, slug, name] = positional.try_into().ok()?;
    Some(Args {
        image,
        slug,
        name,
        keep_x,
        keep_y,
    })
}

/// Random bits that are the same for the same name, so running again does not
/// change the files (splitmix64, seeded with FNV-1a).
struct Noise(u64);

impl Noise {
    fn new(name: &str) -> Self {
        Self(name.bytes().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3)
        }))
    }

    fn bit(&mut self) -> bool {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) >> 63 == 1
    }
}

/// The part of the image that the orange line surrounds, if there is one.
fn inside_frame(image: &RgbImage) -> Option<RgbImage> {
    let (width, height) = image.dimensions();
    let is_orange = |x, y| {
        let [r, g, b] = image.get_pixel(x, y).0;
        r > 200 && g < 150 && b < 110
    };
    let is_line = |orange: usize, length: u32| orange * 2 > length as usize;
    let cols: Vec<u32> = (0..width)
        .filter(|&x| is_line((0..height).filter(|&y| is_orange(x, y)).count(), height))
        .collect();
    let rows: Vec<u32> = (0..height)
        .filter(|&y| is_line((0..width).filter(|&x| is_orange(x, y)).count(), width))
        .collect();

    let between = |lines: &[u32], length: u32| {
        let start = lines.iter().filter(|&&l| l < length / 2).max()? + 1;
        let end = *lines.iter().find(|&&l| l > length / 2)?;
        Some((start, end - start))
    };
    let (x, w) = between(&cols, width)?;
    let (y, h) = between(&rows, height)?;
    Some(imageops::crop_imm(image, x, y, w, h).to_image())
}

fn to_gray(image: &RgbImage) -> Gray {
    Gray {
        width: image.width() as usize,
        height: image.height() as usize,
        values: image
            .pixels()
            .map(|p| p.0.iter().map(|&c| f64::from(c)).sum::<f64>() / 3.0)
            .collect(),
    }
}

/// Whether the blocks fill the frame without cutting more than 15% of a side.
/// More than that means the block size was misread.
fn fits_frame(blocks: &Gray) -> bool {
    let fits = |blocks: usize, frame: usize| blocks >= frame && blocks * 85 <= frame * 100;
    fits(blocks.width, PICTURE_WIDTH) && fits(blocks.height, PICTURE_HEIGHT)
}

/// Scales the picture until it covers the frame, for when its blocks can't be
/// read. The dithering suffers.
fn rescale(picture: &RgbImage) -> Gray {
    let (width, height) = (f64::from(picture.width()), f64::from(picture.height()));
    let scale = (PICTURE_WIDTH as f64 / width).max(PICTURE_HEIGHT as f64 / height);
    to_gray(&imageops::resize(
        picture,
        ((width * scale).round() as u32).max(PICTURE_WIDTH as u32),
        ((height * scale).round() as u32).max(PICTURE_HEIGHT as u32),
        imageops::FilterType::Triangle,
    ))
}

/// Palette indexes of the whole image: the static, the frame and the picture,
/// cut to the frame from the block at `left` and `top`.
fn compose(blocks: &Gray, left: usize, top: usize, mut noise: Noise) -> Vec<u8> {
    let mut indexes = Vec::with_capacity(WIDTH * HEIGHT);
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            // Distance to the closest edge of the image.
            let depth = x.min(y).min(WIDTH - 1 - x).min(HEIGHT - 1 - y);
            indexes.push(if depth < BAND {
                if noise.bit() {
                    VIOLET
                } else {
                    BLACK
                }
            } else if depth == BAND {
                ORANGE
            } else if blocks.at(left + x - BAND - 1, top + y - BAND - 1) > THRESHOLD {
                BONE
            } else {
                BLACK
            });
        }
    }
    indexes
}

/// Draws each block as `scale` by `scale` pixels.
fn enlarge(indexes: &[u8], scale: usize) -> Vec<u8> {
    indexes
        .chunks(WIDTH)
        .flat_map(|row| {
            let row: Vec<u8> = row
                .iter()
                .flat_map(|&index| std::iter::repeat_n(index, scale))
                .collect();
            row.repeat(scale)
        })
        .collect()
}

/// A PNG with the four colors as its palette, at two bits per pixel.
fn write_card(path: &Path, indexes: &[u8]) -> Result<()> {
    let file = BufWriter::new(File::create(path)?);
    let size = |blocks: usize| (blocks * CARD_SCALE) as u32;
    let mut encoder = png::Encoder::new(file, size(WIDTH), size(HEIGHT));
    encoder.set_color(png::ColorType::Indexed);
    encoder.set_depth(png::BitDepth::Two);
    encoder.set_palette(PALETTE.as_flattened());
    encoder.set_compression(png::Compression::High);
    // Rows repeat, so matching whole rows beats filtering them.
    encoder.set_filter(png::Filter::NoFilter);
    let packed: Vec<u8> = enlarge(indexes, CARD_SCALE)
        .chunks(4)
        .map(|p| p.iter().fold(0, |byte, index| byte << 2 | index))
        .collect();
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&packed)?;
    writer.finish()?;
    Ok(())
}

fn write_cover(path: &Path, indexes: &[u8]) -> Result<()> {
    let pixels: Vec<u8> = enlarge(indexes, COVER_SCALE)
        .iter()
        .flat_map(|&index| PALETTE[usize::from(index)])
        .collect();
    let size = |blocks: usize| (blocks * COVER_SCALE) as u32;
    let webp = webp::Encoder::from_rgb(&pixels, size(WIDTH), size(HEIGHT))
        .encode_simple(true, 100.0)
        .map_err(|e| format!("can't encode {}: {e:?}", path.display()))?;
    fs::write(path, &*webp)?;
    Ok(())
}

/// blog-gen takes any `*-cover.*` and `*-card.*` in the post, so a pair with
/// another name would leave it two to choose from.
fn check_other_covers(post: &Path, name: &str) -> Result<()> {
    for entry in fs::read_dir(post)? {
        let file = entry?.file_name().to_string_lossy().into_owned();
        let stem = file
            .rsplit_once('.')
            .map_or(file.as_str(), |(stem, _)| stem);
        let theme = stem
            .strip_suffix("-cover")
            .or_else(|| stem.strip_suffix("-card"));
        if theme.is_some_and(|theme| theme != name) {
            return Err(format!("{} already has another cover: {file}", post.display()).into());
        }
    }
    Ok(())
}

fn run(args: &Args) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("manifest has a parent");
    let post = root.join("content/blog").join(&args.slug);
    if !post.join("index.md").is_file() {
        return Err(format!("no post at {}", post.display()).into());
    }
    check_other_covers(&post, &args.name)?;

    let image = image::open(&args.image)
        .map_err(|e| format!("can't read {}: {e}", args.image))?
        .into_rgb8();
    let picture = inside_frame(&image).unwrap_or_else(|| {
        eprintln!("no orange frame found, using the whole image");
        image
    });
    let blocks = grid::read_blocks(&to_gray(&picture), PICTURE_WIDTH, PICTURE_HEIGHT)
        .filter(fits_frame)
        .unwrap_or_else(|| {
            eprintln!("can't read the pixel blocks, rescaling instead: check the dithering");
            rescale(&picture)
        });

    let (extra_x, extra_y) = (blocks.width - PICTURE_WIDTH, blocks.height - PICTURE_HEIGHT);
    let (left, top) = (
        args.keep_x.cut_before(extra_x),
        args.keep_y.cut_before(extra_y),
    );
    println!(
        "read {}x{} blocks, cut {left} left, {} right, {top} top, {} bottom",
        blocks.width,
        blocks.height,
        extra_x - left,
        extra_y - top,
    );

    let indexes = compose(&blocks, left, top, Noise::new(&args.name));
    let cover = post.join(format!("{}-cover.webp", args.name));
    let card = post.join(format!("{}-card.png", args.name));
    write_cover(&cover, &indexes)?;
    write_card(&card, &indexes)?;
    println!("wrote {}\nwrote {}", cover.display(), card.display());
    Ok(())
}

fn main() -> ExitCode {
    let Some(args) = parse_args(std::env::args().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cover-gen: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Option<Args> {
        parse_args(line.split_whitespace().map(String::from))
    }

    #[test]
    fn sides_can_be_given_anywhere() {
        let parsed = args("--keep-x right a.png slug --keep-y top name").expect("valid");
        assert_eq!((parsed.keep_x, parsed.keep_y), (Keep::End, Keep::Start));
        assert_eq!(parsed.name, "name");
    }

    #[test]
    fn bad_arguments_are_refused() {
        for line in [
            "a.png slug",
            "a.png slug name more",
            "a.png slug name --keep-x top",
        ] {
            assert_eq!(args(line), None, "{line}");
        }
    }

    #[test]
    fn a_finished_image_reads_back_the_same() {
        let mut noise = Noise::new("picture");
        let blocks = Gray {
            width: PICTURE_WIDTH,
            height: PICTURE_HEIGHT,
            values: (0..PICTURE_WIDTH * PICTURE_HEIGHT)
                .map(|_| if noise.bit() { 230.0 } else { 15.0 })
                .collect(),
        };
        let indexes = compose(&blocks, 0, 0, Noise::new("a"));
        let scale = 4;
        let pixels = enlarge(&indexes, scale)
            .iter()
            .flat_map(|&index| PALETTE[usize::from(index)])
            .collect();
        let image = RgbImage::from_raw((WIDTH * scale) as u32, (HEIGHT * scale) as u32, pixels)
            .expect("three bytes per pixel");

        let picture = inside_frame(&image).expect("it has a frame");
        let read = grid::read_blocks(&to_gray(&picture), PICTURE_WIDTH, PICTURE_HEIGHT)
            .filter(fits_frame)
            .expect("the blocks are exact");
        assert_eq!(compose(&read, 0, 0, Noise::new("a")), indexes);
    }
}
