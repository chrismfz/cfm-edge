//! The lines a worker has not given to the daemon yet. It keeps them while there is no daemon, as many as `max`
//! bytes hold, the newest; and a line that a broken connection cut in two is sent again whole.

/// Each line ends with a LF, and has none before that (`line`).
pub struct Queue {
    data: Vec<u8>,
    /// where the oldest line that is not all sent begins
    head: usize,
    /// what is before it is sent: in that line, or at its start
    sent: usize,
    max: usize,
}

/// A buffer larger than this is given back once it is empty.
const KEPT: usize = 256 << 10;

impl Queue {
    pub fn new(max: usize) -> Self {
        Queue { data: Vec::new(), head: 0, sent: 0, max }
    }

    /// The bytes that wait.
    pub fn len(&self) -> usize {
        self.data.len() - self.sent
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn rest(&self) -> &[u8] {
        &self.data[self.sent..]
    }

    /// One more line, which `make` puts at the end of what it is given; nothing, or half a line, is none.
    pub fn push<T>(&mut self, make: impl FnOnce(&mut Vec<u8>) -> T) -> T {
        self.pack();
        let was = self.data.len();
        let out = make(&mut self.data);
        if self.data[was..].last() != Some(&b'\n') {
            self.data.truncate(was);
        }
        out
    }

    /// Takes a line back that `push` did not finish (a panic in `make`).
    pub fn mend(&mut self) {
        let whole = memchr::memrchr(b'\n', &self.data).map_or(0, |i| i + 1);
        self.data.truncate(whole.max(self.sent));
    }

    /// The oldest lines go until what is left fits: how many. `cut`: the connection had a part of one of them, and has to
    /// be closed.
    pub fn trim(&mut self) -> Dropped {
        self.trim_to(self.max)
    }

    pub fn trim_to(&mut self, max: usize) -> Dropped {
        let over = (self.data.len() - self.head).saturating_sub(max);
        if over == 0 {
            return Dropped::default();
        }
        let from = self.head + over;
        let to = memchr::memchr(b'\n', &self.data[from - 1..]).map_or(self.data.len(), |i| from + i);
        self.drop_to(to)
    }

    /// The lines from before `oldest` go (Unix seconds; a line begins with its time), as `trim`'s do.
    pub fn expire(&mut self, oldest: u64) -> Dropped {
        let mut to = self.head;
        while let Some(n) = memchr::memchr(b'\n', &self.data[to..]) {
            let line = &self.data[to..to + n];
            let secs = line.iter().take(12).take_while(|c| c.is_ascii_digit()).fold(0u64, |s, c| s * 10 + u64::from(c - b'0'));
            if secs >= oldest {
                break;
            }
            to += n + 1;
        }
        self.drop_to(to)
    }

    fn drop_to(&mut self, to: usize) -> Dropped {
        let lines = memchr::memchr_iter(b'\n', &self.data[self.head..to]).count() as u64;
        let cut = lines > 0 && self.sent > self.head;
        if lines > 0 {
            (self.head, self.sent) = (to, to);
        }
        Dropped { lines, cut }
    }

    /// `n` more bytes are sent: how many lines that ends.
    pub fn sent(&mut self, n: usize) -> u64 {
        let to = (self.sent + n).min(self.data.len());
        let new = &self.data[self.sent..to];
        let lines = memchr::memchr_iter(b'\n', new).count() as u64;
        if let Some(i) = memchr::memrchr(b'\n', new) {
            self.head = self.sent + i + 1;
        }
        self.sent = to;
        if self.is_empty() && self.head == self.sent {
            self.data.clear();
            (self.head, self.sent) = (0, 0);
            if self.data.capacity() > KEPT {
                self.data = Vec::new();
            }
        }
        lines
    }

    /// The connection is gone: a line it had only a part of is sent again.
    pub fn cut(&mut self) {
        self.sent = self.head;
    }

    /// The lines that wait.
    pub fn lines(&self) -> u64 {
        memchr::memchr_iter(b'\n', self.rest()).count() as u64
    }

    /// What is sent makes room, once it is the larger half.
    fn pack(&mut self) {
        if self.head > self.data.len() / 2 && self.head > 4096 {
            self.data.drain(..self.head);
            self.sent -= self.head;
            self.head = 0;
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Dropped {
    pub lines: u64,
    pub cut: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(q: &mut Queue, s: &str) {
        q.push(|b| b.extend_from_slice(s.as_bytes()));
    }

    #[test]
    fn a_cut_line_is_sent_again() {
        let mut q = Queue::new(100);
        put(&mut q, "10 a\n");
        put(&mut q, "11 b\n");
        assert_eq!(q.sent(7), 1);
        assert_eq!(q.rest(), b" b\n");
        q.cut();
        assert_eq!((q.rest(), q.lines()), (&b"11 b\n"[..], 1));
        assert_eq!(q.sent(5), 1);
        assert!(q.is_empty() && q.data.is_empty());
        q.cut();
        assert!(q.is_empty());
    }

    #[test]
    fn half_a_line_is_none() {
        let mut q = Queue::new(100);
        put(&mut q, "1\n");
        put(&mut q, "2");
        put(&mut q, "");
        assert_eq!(q.rest(), b"1\n");
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            q.push(|b| {
                b.extend_from_slice(b"3 of a line");
                panic!("made")
            })
        }));
        assert!(made.is_err());
        q.mend();
        assert_eq!(q.rest(), b"1\n");
        q.sent(1);
        q.mend();
        assert_eq!(q.rest(), b"\n");
    }

    #[test]
    fn the_oldest_go() {
        let mut q = Queue::new(10);
        for i in 0..4 {
            put(&mut q, &format!("{i}23\n"));
        }
        assert_eq!(q.trim(), Dropped { lines: 2, cut: false });
        assert_eq!(q.rest(), b"223\n323\n");
        assert_eq!(q.trim(), Dropped::default());
        q.sent(1);
        put(&mut q, "423\n");
        assert_eq!(q.trim(), Dropped { lines: 1, cut: true });
        assert_eq!(q.rest(), b"323\n423\n");
        // one line longer than all of it
        put(&mut q, "0123456789012\n");
        assert_eq!(q.trim(), Dropped { lines: 3, cut: false });
        assert!(q.is_empty());
    }

    #[test]
    fn the_old_go() {
        let mut q = Queue::new(1000);
        for t in ["98.5\tx\n", "99.9\ty\n", "100.0\tz\n", "7\tlate\n"] {
            put(&mut q, t);
        }
        assert_eq!(q.expire(98), Dropped::default());
        q.sent(2);
        assert_eq!(q.expire(100), Dropped { lines: 2, cut: true });
        assert_eq!(q.rest(), b"100.0\tz\n7\tlate\n");
        assert_eq!(q.expire(101).lines, 2);
        assert!(q.is_empty());
    }

    /// Whatever happens, the daemon gets whole lines, each once, in order, but for those that were dropped.
    #[test]
    fn whatever_happens() {
        let mut seed = 1u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut q = Queue::new(3000);
        let (mut made, mut dropped) = (0u64, 0);
        let (mut got, mut wire) = (Vec::<u64>::new(), Vec::<u8>::new());
        // what a connection brought: its whole lines
        let mut taken = |wire: &mut Vec<u8>| {
            let whole = wire.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1);
            for l in wire[..whole].split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
                let s = std::str::from_utf8(l).unwrap();
                assert!(s.ends_with("e"), "{s}");
                got.push(s.split('\t').next().unwrap().parse().unwrap());
            }
            wire.clear();
        };
        for _ in 0..200_000 {
            match next(20) {
                0 => {
                    q.cut();
                    taken(&mut wire);
                }
                1..=8 => {
                    let n = (next(500) as usize).min(q.len());
                    wire.extend_from_slice(&q.rest()[..n]);
                    q.sent(n);
                }
                9 => {
                    let d = q.expire(made.saturating_sub(next(60)));
                    dropped += d.lines;
                    if d.cut {
                        taken(&mut wire);
                    }
                }
                _ => {
                    made += 1;
                    let pad = "x".repeat(next(120) as usize);
                    put(&mut q, &format!("{made}\t{pad}e\n"));
                    let d = q.trim();
                    dropped += d.lines;
                    if d.cut {
                        taken(&mut wire);
                    }
                    assert!(q.data.len() - q.head <= 3000 && q.data.len() < 20_000);
                }
            }
        }
        wire.extend_from_slice(q.rest());
        q.sent(q.len());
        taken(&mut wire);
        assert!(got.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(got.len() as u64 + dropped, made);
        assert!(dropped > 0 && got.len() > 1000, "{} {dropped}", got.len());
    }
}
