use super::*;
#[derive(Default, Serialize, Deserialize)]
pub struct Forest {
    pub first: u64,
    pub last: u64,
    pub samples: u64,
    pub score: Option<f64>,
    pub streak: u32,
    config: (usize, usize, u32, u64, usize),
    reference: Vec<u16>,
    current: Vec<u16>,
    #[serde(skip)]
    splits: Vec<(u8, f32)>,
}
fn random(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *seed >> 16
}
fn build(seed: &mut u64, range: &mut [(f32, f32)], tree: &mut [(u8, f32)], i: usize) {
    if i >= tree.len() / 2 {
        return;
    }
    let d = random(seed) as usize % range.len();
    let (lo, hi) = range[d];
    let mid = (lo + hi) * 0.5;
    tree[i] = (d as u8, mid);
    range[d].1 = mid;
    build(seed, range, tree, i * 2 + 1);
    range[d] = (mid, hi);
    build(seed, range, tree, i * 2 + 2);
    range[d] = (lo, hi)
}
impl Forest {
    pub fn ready(&self) -> bool {
        self.samples >= self.config.2 as u64 && self.samples > 0
    }
    pub fn observe_vector(
        &mut self,
        x: &[Option<f64>],
        cfg: &Ml,
        t: u64,
        freeze: bool,
        warm: u64,
    ) -> Option<f64> {
        if x.iter().flatten().count() < 2 {
            return None;
        }
        let size = (2usize << cfg.depth) - 1;
        let total = size * cfg.trees;
        let config = (cfg.trees, cfg.depth, cfg.window_size, cfg.seed, x.len());
        if self.config != config
            || self.reference.len() != total
            || self.current.len() != total
            || t < self.last
        {
            *self = Self {
                first: t,
                config,
                reference: vec![0; total],
                current: vec![0; total],
                ..Default::default()
            }
        }
        if self.splits.len() != total {
            let mut seed = cfg.seed;
            self.splits = vec![(0, 0.); total];
            for tree in self.splits.chunks_mut(size) {
                let mut ranges: Vec<_> = x
                    .iter()
                    .map(|_| {
                        let center = (random(&mut seed) % 10000) as f32 / 10000.;
                        let radius = 2. * center.max(1. - center);
                        (center - radius, center + radius)
                    })
                    .collect();
                build(&mut seed, &mut ranges, tree, 0)
            }
        }
        self.last = t;
        let mut mass = 0.;
        let mut baseline = 0.;
        let mut path = Vec::with_capacity(cfg.trees * (cfg.depth + 1));
        let cutoff = (cfg.window_size / 10).max(1);
        for base in (0..total).step_by(size) {
            let mut i = base;
            let mut leaf = false;
            for depth in 0..=cfg.depth {
                path.push(i);
                if !leaf && (depth == cfg.depth || u32::from(self.reference[i]) <= cutoff) {
                    mass += f64::from(self.reference[i]) * (1 << depth) as f64;
                    leaf = true
                }
                if depth == cfg.depth {
                    break;
                }
                let (d, mid) = self.splits[i];
                let left = base + 2 * (i - base) + 1;
                i = left
                    + usize::from(match x[d as usize] {
                        Some(v) => v >= mid as f64,
                        None => {
                            self.reference[left + 1].max(self.current[left + 1])
                                > self.reference[left].max(self.current[left])
                        }
                    });
            }
            baseline += cfg.window_size as f64 * (1 << cfg.depth) as f64
        }
        let score = (self.ready() && t.saturating_sub(self.first) >= warm)
            .then(|| (1. - mass / baseline).clamp(0., 1.));
        self.score = score;
        if !freeze {
            if score.is_some_and(|s| s >= 0.8) {
                self.streak = self.streak.saturating_add(1)
            } else {
                self.streak = 0
            }
            if self.streak == 0
                || self.streak > cfg.window_size * 4 && self.streak.is_multiple_of(8)
            {
                for i in path {
                    self.current[i] = self.current[i].saturating_add(1)
                }
                self.samples += 1;
                if self.samples.is_multiple_of(cfg.window_size as u64) {
                    std::mem::swap(&mut self.reference, &mut self.current);
                    self.current.fill(0)
                }
            }
        }
        score
    }
}
