use std::{
    io::{IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

static COLOR: OnceLock<bool> = OnceLock::new();
static FANCY_ERR: OnceLock<bool> = OnceLock::new();

fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) || std::env::var("TERM").is_ok_and(|t| t == "dumb")
}

pub fn fancy() -> bool {
    *COLOR.get_or_init(|| !no_color() && std::io::stdout().is_terminal() && vt(false))
}

fn fancy_err() -> bool {
    *FANCY_ERR.get_or_init(|| !no_color() && std::io::stderr().is_terminal() && vt(true))
}

#[cfg(windows)]
fn vt(stderr: bool) -> bool {
    crate::win::enable_vt(stderr)
}
#[cfg(not(windows))]
fn vt(_: bool) -> bool {
    true
}

fn full_glyphs() -> bool {
    static G: OnceLock<bool> = OnceLock::new();
    *G.get_or_init(|| !cfg!(windows) || std::env::var_os("WT_SESSION").is_some() || std::env::var_os("TERM_PROGRAM").is_some())
}

pub fn tick() -> &'static str {
    if full_glyphs() {
        "✓"
    } else {
        "√"
    }
}

pub fn cross() -> &'static str {
    if full_glyphs() {
        "✗"
    } else {
        "×"
    }
}

fn paint(on: bool, code: &str, s: &str) -> String {
    if on {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

const ACCENT: &str = "38;2;240;185;11";
const DIM: &str = "2";
const RED: &str = "38;2;220;80;70";
const BOLD: &str = "1";

pub fn accent(s: &str) -> String {
    paint(fancy(), ACCENT, s)
}
pub fn dim(s: &str) -> String {
    paint(fancy(), DIM, s)
}
pub fn bold(s: &str) -> String {
    paint(fancy(), BOLD, s)
}
pub fn red(s: &str) -> String {
    paint(fancy(), RED, s)
}

pub fn ok_line(s: &str) -> String {
    format!("{} {s}", accent(tick()))
}
pub fn fail_line(s: &str) -> String {
    format!("{} {s}", red(cross()))
}
pub fn warn_line(s: &str) -> String {
    format!("{} {s}", accent("!"))
}

pub fn error(what: &str, todo: &str) {
    let on = fancy_err();
    eprintln!("{} {what}", paint(on, RED, cross()));
    if !todo.is_empty() {
        eprintln!("  {}", paint(on, DIM, todo));
    }
}

fn width(s: &str) -> usize {
    // Visible width: skip ANSI escapes.
    let mut w = 0;
    let mut esc = false;
    for c in s.chars() {
        match (esc, c) {
            (false, '\x1b') => esc = true,
            (true, 'm') => esc = false,
            (true, _) => {}
            (false, _) => w += 1,
        }
    }
    w
}

fn wrap(s: &str, max: usize) -> Vec<String> {
    if width(s) <= max {
        return vec![s.to_string()];
    }
    let mut out = vec![];
    let mut cur = String::new();
    for word in s.split(' ') {
        let mut word = word.to_string();
        while width(&word) > max {
            let (a, b) = word.split_at(word.char_indices().nth(max).map_or(word.len(), |(i, _)| i));
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(a.to_string());
            word = b.to_string();
        }
        if !cur.is_empty() && width(&cur) + 1 + width(&word) > max {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(&word);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn boxed(title: &str, lines: &[String]) -> String {
    if !fancy() {
        let mut s = format!("{title}\n");
        for l in lines {
            s.push_str(&format!("  {l}\n"));
        }
        return s;
    }
    let max = 76;
    let body: Vec<String> = lines.iter().flat_map(|l| wrap(l, max)).collect();
    let inner = body.iter().map(|l| width(l)).chain([width(title) + 2]).max().unwrap_or(0).min(max);
    let mut s = format!("{}{}{}\n", dim("╭─ "), accent(&bold(title)), dim(&format!(" {}╮", "─".repeat(inner.saturating_sub(width(title) + 1)))));
    for l in body {
        s.push_str(&format!("{} {}{} {}\n", dim("│"), l, " ".repeat(inner - width(&l)), dim("│")));
    }
    s.push_str(&dim(&format!("╰{}╯", "─".repeat(inner + 2))));
    s.push('\n');
    s
}

pub fn rows(rows: &[(String, String)]) -> Vec<String> {
    let w = rows.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
    rows.iter().map(|(k, v)| format!("{}{}  {v}", dim(k), " ".repeat(w - width(k)))).collect()
}

pub struct Spinner {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    msg: String,
}

impl Spinner {
    pub fn start(msg: &str) -> Spinner {
        let stop = Arc::new(AtomicBool::new(false));
        let handle = fancy_err().then(|| {
            let (stop, msg) = (stop.clone(), msg.to_string());
            std::thread::spawn(move || {
                let frames: &[&str] =
                    if full_glyphs() { &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"] } else { &["|", "/", "-", "\\"] };
                let mut i = 0;
                while !stop.load(Ordering::Relaxed) {
                    eprint!("\r{} {}", paint(true, ACCENT, frames[i % frames.len()]), paint(true, DIM, &msg));
                    let _ = std::io::stderr().flush();
                    i += 1;
                    std::thread::sleep(Duration::from_millis(80));
                }
                eprint!("\r\x1b[2K");
            })
        });
        Spinner { stop, handle, msg: msg.to_string() }
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    pub fn ok(mut self, s: &str) {
        self.halt();
        eprintln!("{} {}", paint(fancy_err(), ACCENT, tick()), if s.is_empty() { &self.msg } else { s });
    }

    pub fn warn(mut self, s: &str) {
        self.halt();
        eprintln!("{} {s}", paint(fancy_err(), ACCENT, "!"));
    }

    pub fn fail(mut self, s: &str) {
        self.halt();
        eprintln!("{} {s}", paint(fancy_err(), RED, cross()));
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.halt();
    }
}

fn read_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

pub fn select(q: &str, options: &[(&str, &str)]) -> usize {
    println!("{} {}", accent("?"), bold(q));
    let w = options.iter().map(|(n, _)| width(n)).max().unwrap_or(0);
    for (i, (name, hint)) in options.iter().enumerate() {
        println!("  {} {name}{}  {}", accent(&format!("{}.", i + 1)), " ".repeat(w - width(name)), dim(hint));
    }
    loop {
        print!("  {} ", dim(&format!("choose 1-{} ›", options.len())));
        let _ = std::io::stdout().flush();
        if let Ok(n) = read_line().parse::<usize>() {
            if (1..=options.len()).contains(&n) {
                return n - 1;
            }
        }
    }
}

pub fn yes(q: &str, default: bool) -> bool {
    print!("{} {} {} ", accent("?"), bold(q), dim(if default { "(Y/n) ›" } else { "(y/N) ›" }));
    let _ = std::io::stdout().flush();
    match read_line().to_ascii_lowercase().as_str() {
        "" => default,
        s => s.starts_with('y'),
    }
}

pub fn input(q: &str, hint: &str) -> String {
    print!("{} {} {} ", accent("?"), bold(q), dim(&format!("{hint} ›")));
    let _ = std::io::stdout().flush();
    read_line()
}

pub fn utc(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

pub fn until(t: u64, now: u64) -> String {
    if t <= now {
        return "expired".into();
    }
    let s = t - now;
    match s {
        s if s >= 86_400 => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
        s if s >= 3600 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        s => format!("{}m", s / 60),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_dates() {
        assert_eq!(super::utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::utc(1_798_761_600), "2027-01-01 00:00 UTC");
    }
}
