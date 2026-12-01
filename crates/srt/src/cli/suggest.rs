const OPTIONS: &[&str] = &[
    "--version",
    "--listen-fd",
    "--decider-fd",
    "--decider-in",
    "--decider-out",
    "--lifeline-fd",
    "--ca-fd",
    "--listen",
    "--listen-any-interface",
    "--plaintext-header-set",
    "--strip-response-header",
    "--debug",
    "--help",
];

pub fn suggestion(word: &str) -> String {
    let Some(word) = word.strip_prefix("--") else {
        return String::new();
    };
    let a = word.encode_utf16().collect::<Vec<_>>();
    let mut best = 3;
    let mut similar = Vec::new();
    for candidate in OPTIONS {
        let b = candidate[2..].encode_utf16().collect::<Vec<_>>();
        if a.len().abs_diff(b.len()) > 3 {
            continue;
        }
        let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
        for (i, row) in d.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in d[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..=a.len() {
            for j in 1..=b.len() {
                d[i][j] = (d[i - 1][j] + 1)
                    .min(d[i][j - 1] + 1)
                    .min(d[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]));
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
                }
            }
        }
        let distance = d[a.len()][b.len()];
        let length = a.len().max(b.len());
        if (length - distance) as f64 / length as f64 <= 0.4 {
            continue;
        }
        if distance < best {
            best = distance;
            similar.clear();
        }
        if distance == best {
            similar.push(*candidate);
        }
    }
    similar.sort_unstable();
    match similar.len() {
        0 => String::new(),
        1 => format!("\n(Did you mean {}?)", similar[0]),
        _ => format!("\n(Did you mean one of {}?)", similar.join(", ")),
    }
}
