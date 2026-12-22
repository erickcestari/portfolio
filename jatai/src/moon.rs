//! Tonight's moon in ASCII, for clients that print to a terminal. The same moon
//! assets/sky.js draws in the browser: change the two together.

use std::f64::consts::PI;

const SYNODIC_DAYS: f64 = 29.530588853;
/// A known new moon (2000-01-06 18:14 UTC), the start of a cycle.
const NEW_MOON: f64 = 947_182_440.0;

const ROWS: usize = 9;
const COLS: usize = 17;
/// A monospace cell, in em, so that the grid makes a round disk.
const CELL_W: f64 = 0.6;
const CELL_H: f64 = 1.1;
const RADIUS: f64 = ROWS as f64 * CELL_H / 2.0;
/// Per cell side, to grade the edges.
const SAMPLES: usize = 4;

/// The darker seas: x, y, radius in units of the moon's radius, y down.
const MARIA: [(f64, f64, f64); 5] = [
    (-0.32, -0.38, 0.3),
    (0.12, -0.32, 0.2),
    (0.3, 0.02, 0.24),
    (-0.58, 0.02, 0.32),
    (-0.12, 0.42, 0.2),
];

/// The moon at `unix` seconds: 9 lines, lit on the right while waxing.
pub fn draw(unix: u64) -> String {
    let phase = phase_at(unix);
    let lines: Vec<String> = (0..ROWS)
        .map(|row| {
            let line: String = (0..COLS).map(|col| cell(row, col, phase)).collect();
            line.trim_end().to_string()
        })
        .collect();
    lines.join("\n")
}

/// Fraction of the cycle since new moon: 0 new, 0.25 first quarter, 0.5 full.
fn phase_at(unix: u64) -> f64 {
    ((unix as f64 - NEW_MOON) / 86_400.0 / SYNODIC_DAYS).rem_euclid(1.0)
}

fn cell(row: usize, col: usize, phase: f64) -> char {
    let (mut disk, mut light) = (0, 0);
    for i in 0..SAMPLES {
        for j in 0..SAMPLES {
            let (x, y) = position(row, col, i, j);
            if x * x + y * y > 1.0 {
                continue;
            }
            disk += 1;
            if is_lit(x, y, phase) {
                light += 1;
            }
        }
    }
    let share = |n: i32| f64::from(n) / (SAMPLES * SAMPLES) as f64;
    if share(light) > 0.55 {
        let x = (col as f64 + 0.5 - COLS as f64 / 2.0) * CELL_W / RADIUS;
        let y = (row as f64 + 0.5 - ROWS as f64 / 2.0) * CELL_H / RADIUS;
        if in_sea(x, y) {
            ':'
        } else {
            '#'
        }
    } else if share(light) > 0.2 {
        '*'
    } else if share(disk) > 0.15 && share(disk) < 0.9 {
        // The unlit limb, faintly, so the whole disk still reads.
        '.'
    } else {
        ' '
    }
}

/// Sample (`i`, `j`) of a cell, in units of the moon's radius.
fn position(row: usize, col: usize, i: usize, j: usize) -> (f64, f64) {
    let at = |cell: usize, sample: usize, cells: usize| {
        cell as f64 + (sample as f64 + 0.5) / SAMPLES as f64 - cells as f64 / 2.0
    };
    (
        at(col, i, COLS) * CELL_W / RADIUS,
        at(row, j, ROWS) * CELL_H / RADIUS,
    )
}

/// The terminator is a half-ellipse that sweeps from the right edge at new moon
/// to the left at full and back.
fn is_lit(x: f64, y: f64, phase: f64) -> bool {
    let edge = (2.0 * PI * phase).cos() * (1.0 - y * y).sqrt();
    if phase < 0.5 {
        x > edge
    } else {
        x < -edge
    }
}

fn in_sea(x: f64, y: f64) -> bool {
    MARIA
        .iter()
        .any(|&(cx, cy, r)| (x - cx).powi(2) + (y - cy).powi(2) < r * r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cycles` lunar cycles after the reference new moon.
    fn moon(cycles: f64) -> String {
        draw((NEW_MOON + cycles * SYNODIC_DAYS * 86_400.0) as u64)
    }

    /// Lit cells left and right of the middle column.
    fn lit_sides(art: &str) -> (usize, usize) {
        let mut sides = (0, 0);
        for (col, c) in art.lines().flat_map(|line| line.chars().enumerate()) {
            match c {
                '#' | ':' | '*' if col < COLS / 2 => sides.0 += 1,
                '#' | ':' | '*' if col > COLS / 2 => sides.1 += 1,
                _ => {}
            }
        }
        sides
    }

    #[test]
    fn the_moon_waxes_from_the_right_and_wanes_to_the_left() {
        assert_eq!(lit_sides(&moon(300.0)), (0, 0), "new");
        let (left, right) = lit_sides(&moon(300.25));
        assert!(left == 0 && right > 30, "first quarter: {left} {right}");
        let (left, right) = lit_sides(&moon(300.75));
        assert!(left > 30 && right == 0, "last quarter: {left} {right}");
    }

    #[test]
    fn the_full_moon_shows_its_seas() {
        let art = moon(300.5);
        assert_eq!(art.lines().count(), ROWS);
        assert!(art.contains("#:"), "{art}");
        assert!(!art.contains(".."), "no unlit limb: {art}");
    }
}
