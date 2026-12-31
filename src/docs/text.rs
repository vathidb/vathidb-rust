//! Full-text indexes: words of a text field, ranked with BM25 (Robertson and Zaragoza, 2009).

use std::collections::HashMap;

/// How fast repeats of a word stop adding to the score.
const K1: f64 = 1.2;
/// How much a long text's score is scaled down.
const B: f64 = 0.75;

/// Words of the text at one field of each live document in a collection.
#[derive(Clone, Default)]
pub struct TextIndex {
    /// Word, then each document holding it and how many times.
    postings: HashMap<String, HashMap<String, u32>>,
    /// Each indexed document's word count and distinct words.
    lengths: HashMap<String, (u32, Vec<String>)>,
    /// Sum of all lengths.
    total: u64,
}

impl TextIndex {
    /// Index `key`'s new text, or drop it on `None`.
    pub fn set(&mut self, key: &str, text: Option<&str>) {
        if let Some((len, old)) = self.lengths.remove(key) {
            self.total -= u64::from(len);
            for w in old {
                if let Some(docs) = self.postings.get_mut(&w) {
                    docs.remove(key);
                    if docs.is_empty() {
                        self.postings.remove(&w);
                    }
                }
            }
        }
        let Some(text) = text else { return };
        let words = words(text);
        if words.is_empty() {
            return;
        }
        for w in &words {
            *self
                .postings
                .entry(w.clone())
                .or_default()
                .entry(key.to_owned())
                .or_default() += 1;
        }
        let len = u32::try_from(words.len()).unwrap_or(u32::MAX);
        let mut distinct = words;
        distinct.sort();
        distinct.dedup();
        self.lengths.insert(key.to_owned(), (len, distinct));
        self.total += u64::from(len);
    }

    /// Documents holding any word of `query`, best match first, with their scores.
    pub fn search(&self, query: &str) -> Vec<(String, f64)> {
        let n = self.lengths.len() as f64;
        if n == 0.0 {
            return Vec::new();
        }
        let avg = self.total as f64 / n;
        let mut terms = words(query);
        terms.sort();
        terms.dedup();
        let mut scores: HashMap<&str, f64> = HashMap::new();
        for t in &terms {
            let Some(docs) = self.postings.get(t) else {
                continue;
            };
            let df = docs.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            for (key, &tf) in docs {
                let tf = f64::from(tf);
                let len = f64::from(self.lengths[key].0);
                let norm = tf + K1 * (1.0 - B + B * len / avg);
                *scores.entry(key).or_default() += idf * tf * (K1 + 1.0) / norm;
            }
        }
        let mut hits: Vec<(String, f64)> =
            scores.into_iter().map(|(k, s)| (k.to_owned(), s)).collect();
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        hits
    }
}

/// Lower-case words, split at spaces and punctuation; vowel signs and other marks of any
/// script stay inside their word.
pub fn words(text: &str) -> Vec<String> {
    text.split(is_separator)
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Spaces, controls, ASCII symbols and the Unicode punctuation blocks.
/// Sentence and clause marks of scripts outside Latin, such as the Devanagari full stop and the
/// Arabic comma, which would otherwise stick to the word before them.
const PUNCTUATION: [char; 12] = [
    '\u{0589}', '\u{05c3}', '\u{060c}', '\u{061b}', '\u{061f}', '\u{06d4}', '\u{0964}', '\u{0965}',
    '\u{0e2f}', '\u{104a}', '\u{104b}', '\u{1362}',
];

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || (c.is_ascii() && !c.is_ascii_alphanumeric())
        || matches!(c, '\u{a0}'..='\u{bf}' | '\u{2000}'..='\u{206f}' | '\u{3000}'..='\u{303f}')
        || PUNCTUATION.contains(&c)
        || matches!(c, '\u{ff01}'..='\u{ff0f}' | '\u{ff1a}'..='\u{ff20}' | '\u{ff3b}'..='\u{ff40}')
        || matches!(c, '\u{ff5b}'..='\u{ff65}')
}
