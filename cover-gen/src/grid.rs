//! Reads the pixel blocks of a generated picture. Image models draw blocks that
//! drift in size and blur into each other, so a fixed grid would misread them.

use std::ops::Range;

/// Brightness of each pixel or block, from 0 to 255, row by row.
#[derive(Clone, Debug, PartialEq)]
pub struct Gray {
    pub width: usize,
    pub height: usize,
    pub values: Vec<f64>,
}

impl Gray {
    pub fn at(&self, x: usize, y: usize) -> f64 {
        self.values[y * self.width + x]
    }

    fn mean(&self, cols: Range<usize>, rows: Range<usize>) -> f64 {
        let count = cols.len() * rows.len();
        let sum: f64 = rows
            .flat_map(|y| cols.clone().map(move |x| self.at(x, y)))
            .sum();
        sum / count as f64
    }

    /// How much the picture changes at each line between two columns, with 0 at
    /// both borders.
    fn column_edges(&self) -> Vec<f64> {
        let mut edges = vec![0.0; self.width + 1];
        for (x, edge) in edges.iter_mut().enumerate().take(self.width).skip(1) {
            *edge = (0..self.height)
                .map(|y| (self.at(x, y) - self.at(x - 1, y)).abs())
                .sum();
        }
        edges
    }

    /// Same as [`Self::column_edges`], between two rows.
    fn row_edges(&self) -> Vec<f64> {
        let mut edges = vec![0.0; self.height + 1];
        for (y, edge) in edges.iter_mut().enumerate().take(self.height).skip(1) {
            *edge = (0..self.width)
                .map(|x| (self.at(x, y) - self.at(x, y - 1)).abs())
                .sum();
        }
        edges
    }
}

/// One brightness per block, or `None` if the blocks are too small to read.
/// `cols` and `rows` are roughly how many blocks to expect.
pub fn read_blocks(picture: &Gray, cols: usize, rows: usize) -> Option<Gray> {
    let x_cuts = cuts(&picture.column_edges(), cols)?;
    let y_cuts = cuts(&picture.row_edges(), rows)?;
    let values = y_cuts
        .windows(2)
        .flat_map(|y| {
            x_cuts
                .windows(2)
                .map(|x| picture.mean(core(x[0], x[1]), core(y[0], y[1])))
        })
        .collect();
    Some(Gray {
        width: x_cuts.len() - 1,
        height: y_cuts.len() - 1,
        values,
    })
}

/// The inside of a block. Its outer pixels are blurred into the next blocks.
fn core(start: usize, end: usize) -> Range<usize> {
    if end - start > 2 {
        start + 1..end - 1
    } else {
        start..end
    }
}

/// Where each block starts and the last one ends.
fn cuts(edges: &[f64], blocks: usize) -> Option<Vec<usize>> {
    let size = block_size(edges, blocks);
    (size >= 3.0).then(|| follow_edges(edges, size))
}

/// The block size, in pixels, at which the edges repeat the most.
fn block_size(edges: &[f64], blocks: usize) -> f64 {
    const STEP: f64 = 0.002;
    let length = edges.len() as f64;
    let smallest = length / (blocks as f64 * 1.35);
    let largest = length / (blocks as f64 * 0.85);

    let strength = |size: f64| {
        let (re, im) = edges
            .iter()
            .enumerate()
            .fold((0.0, 0.0), |(re, im), (i, edge)| {
                let (sin, cos) = (std::f64::consts::TAU * i as f64 / size).sin_cos();
                (re + edge * cos, im + edge * sin)
            });
        f64::hypot(re, im)
    };
    (0..((largest - smallest) / STEP) as usize)
        .map(|i| smallest + i as f64 * STEP)
        .map(|size| (strength(size), size))
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map_or(0.0, |(_, size)| size)
}

/// Picks the cuts that land on the strongest edges while keeping every block
/// close to `size`.
fn follow_edges(edges: &[f64], size: f64) -> Vec<usize> {
    const DRIFT_COST: f64 = 0.6;
    let mut sorted = edges.to_vec();
    sorted.sort_by(f64::total_cmp);
    let strong = sorted[sorted.len() * 95 / 100].max(1e-9);

    let slack = size as usize;
    let mut best = vec![f64::NEG_INFINITY; edges.len()];
    let mut came_from = vec![None; edges.len()];
    best[..slack].fill(0.0);
    for i in slack..edges.len() {
        let edge = (edges[i] / strong).min(2.0);
        for step in slack - 1..=(slack + 2).min(i) {
            let score = best[i - step] + edge - DRIFT_COST * (step as f64 - size).powi(2);
            if score > best[i] {
                best[i] = score;
                came_from[i] = Some(i - step);
            }
        }
    }

    let last = (edges.len() - slack..edges.len())
        .max_by(|&a, &b| best[a].total_cmp(&best[b]))
        .expect("slack is at least 3");
    let mut cuts: Vec<usize> = std::iter::successors(Some(last), |&i| came_from[i]).collect();
    cuts.reverse();
    cuts
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A picture of random black and white blocks, as wide and tall as `widths`
    /// and `heights` say, and the blocks it was drawn from.
    fn drawn(widths: &[usize], heights: &[usize]) -> (Gray, Gray) {
        let mut noise = crate::Noise::new("grid");
        let blocks = Gray {
            width: widths.len(),
            height: heights.len(),
            values: (0..widths.len() * heights.len())
                .map(|_| if noise.bit() { 230.0 } else { 15.0 })
                .collect(),
        };
        let spread = |sizes: &[usize]| -> Vec<usize> {
            sizes
                .iter()
                .enumerate()
                .flat_map(|(i, &size)| std::iter::repeat_n(i, size))
                .collect()
        };
        let (xs, ys) = (spread(widths), spread(heights));
        let picture = Gray {
            width: xs.len(),
            height: ys.len(),
            values: ys
                .iter()
                .flat_map(|&y| xs.iter().map(move |&x| (x, y)))
                .map(|(x, y)| blocks.at(x, y))
                .collect(),
        };
        (picture, blocks)
    }

    fn blurred(picture: &Gray) -> Gray {
        let mut out = picture.clone();
        for y in 1..picture.height - 1 {
            for x in 1..picture.width - 1 {
                out.values[y * picture.width + x] = 0.6 * picture.at(x, y)
                    + 0.1 * (picture.at(x - 1, y) + picture.at(x + 1, y))
                    + 0.1 * (picture.at(x, y - 1) + picture.at(x, y + 1));
            }
        }
        out
    }

    #[test]
    fn exact_blocks_are_read_back() {
        let (picture, blocks) = drawn(&[8; 60], &[8; 40]);
        assert_eq!(read_blocks(&picture, 60, 40), Some(blocks));
    }

    #[test]
    fn drifting_blurred_blocks_are_read_back() {
        let drift = |count: usize| -> Vec<usize> {
            (0..count).map(|i| if i % 9 == 4 { 5 } else { 4 }).collect()
        };
        let (picture, blocks) = drawn(&drift(90), &drift(60));
        let read = read_blocks(&blurred(&picture), 88, 58).expect("the blocks are large enough");
        assert_eq!((read.width, read.height), (90, 60));
        let wrong = read
            .values
            .iter()
            .zip(&blocks.values)
            .filter(|(a, b)| (**a > 122.0) != (**b > 122.0))
            .count();
        assert_eq!(wrong, 0);
    }

    #[test]
    fn blocks_of_a_pixel_or_two_are_refused() {
        let (picture, _) = drawn(&[2; 60], &[2; 40]);
        assert_eq!(read_blocks(&picture, 60, 40), None);
    }
}
