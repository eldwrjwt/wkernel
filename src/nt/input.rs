//! Keyboard and mouse: what the class drivers of Windows are to those who read from
//! `\Device\KeyboardClass0` and `\Device\PointerClass0`. win32k does so with calls that end when
//! there is something to tell.
//!
//! Whatever has events, a script, a device of the host or a window, gives them to `push`, from
//! any host thread. Nobody looks for them in between: a reader sleeps, or has a request here.
//! A key that is held repeats here, so a source says only when it goes down and up.
//!
//! Lock order: the object tables, then a device.
use super::{
    Attributes, Blob, Cx,
    io::{self, Call, Device, Io, Request},
    put,
};
use crate::{
    kernel::{host_thread, kernel, me},
    lock::{Bell, Mutex},
    ob::{self, Object, tables},
    screen,
    status::*,
    vm,
};
use std::{
    collections::VecDeque,
    io::{BufRead, BufReader},
    os::unix::fs::FileTypeExt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Keyboard,
    Mouse,
}
pub const KINDS: [Kind; 2] = [Kind::Keyboard, Kind::Mouse];

impl Kind {
    pub fn device(self) -> &'static str {
        match self {
            Kind::Keyboard => r"\Device\KeyboardClass0",
            Kind::Mouse => r"\Device\PointerClass0",
        }
    }
    fn of(path: &str) -> Option<Kind> {
        KINDS.into_iter().find(|k| path.eq_ignore_ascii_case(k.device()))
    }
    /// The size of a record: KEYBOARD_INPUT_DATA, MOUSE_INPUT_DATA.
    fn record(self) -> usize {
        match self {
            Kind::Keyboard => 12,
            Kind::Mouse => 24,
        }
    }
}

// Flags of a key: it goes up; codes that follow 0xE0 or 0xE1.
const BREAK: u16 = 1;
const E0: u16 = 2;
const E1: u16 = 4;

// Flags of a movement.
const ABSOLUTE: u16 = 1;

// What buttons and wheels do. The flag for a button that goes up is the next one.
const LEFT: u16 = 1;
const RIGHT: u16 = 4;
const MIDDLE: u16 = 0x10;
const X1: u16 = 0x40;
const X2: u16 = 0x100;
const WHEEL: u16 = 0x400;
const TILT: u16 = 0x800;

/// Something a person did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// A scan code of set 1, and flags.
    Key { code: u16, flags: u16 },
    /// With `ABSOLUTE`, x and y go from 0 to 65535 across the screen; else they are steps.
    Mouse { flags: u16, buttons: u16, data: i16, x: i32, y: i32 },
}

impl Event {
    pub fn kind(&self) -> Kind {
        match self {
            Event::Key { .. } => Kind::Keyboard,
            Event::Mouse { .. } => Kind::Mouse,
        }
    }
    /// A place on the screen, in pixels. What it is rounded to is the middle of the pixel.
    pub fn at((x, y): (i32, i32), (w, h): (u32, u32)) -> Event {
        let part = |v: i32, n: u32| ((2 * i64::from(v) + 1) * 32768 / i64::from(n)).clamp(0, 65535) as i32;
        Event::Mouse { flags: ABSOLUTE, buttons: 0, data: 0, x: part(x, w), y: part(y, h) }
    }
    fn by(x: i32, y: i32) -> Event {
        Event::Mouse { flags: 0, buttons: 0, data: 0, x, y }
    }
    fn press(buttons: u16, data: i16) -> Event {
        Event::Mouse { flags: 0, buttons, data, x: 0, y: 0 }
    }
    fn record(&self) -> Vec<u8> {
        match *self {
            // Unit, code, flags, reserved, extra information.
            Event::Key { code, flags } => Blob::default().w(0).w(code).w(flags).w(0).d(0).0,
            // Unit, flags, (aligned) buttons and their data, raw buttons, movement, extra information.
            Event::Mouse { flags, buttons, data, x, y } => {
                Blob::default().w(0).w(flags).w(buttons).w(data as u16).d(0).d(x as u32).d(y as u32).d(0).0
            }
        }
    }
    /// Takes up a movement that comes right after, if nobody can tell the difference.
    fn merge(&mut self, next: &Event) -> bool {
        match (self, *next) {
            (Event::Mouse { flags, buttons: 0, x, y, .. }, Event::Mouse { flags: f, buttons: 0, x: dx, y: dy, .. })
                if *flags == f =>
            {
                let relative = f & ABSOLUTE == 0;
                (*x, *y) = if relative { (x.saturating_add(dx), y.saturating_add(dy)) } else { (dx, dy) };
                true
            }
            _ => false,
        }
    }
}

/// As many as the class drivers keep; what comes when nobody has read those is lost.
const ROOM: usize = 100;

/// How fast a key repeats: how often a second, and after how many milliseconds it begins.
#[derive(Clone, Copy)]
struct Speed {
    rate: u16,
    delay: u16,
}
const SLOWEST: Speed = Speed { rate: 2, delay: 1000 };
const FASTEST: Speed = Speed { rate: 30, delay: 250 };
impl Default for Speed {
    /// What a keyboard does that nobody has told anything.
    fn default() -> Self {
        FASTEST
    }
}
impl Speed {
    fn delay(self) -> Duration {
        Duration::from_millis(self.delay.clamp(FASTEST.delay, SLOWEST.delay).into())
    }
    fn period(self) -> Duration {
        Duration::from_secs(1) / u32::from(self.rate.clamp(SLOWEST.rate, FASTEST.rate))
    }
}

#[derive(Default)]
struct State {
    events: VecDeque<Event>,
    /// Those who may read, in the order they came: their number and their session.
    readers: Vec<(u64, u32)>,
    waiting: Vec<(u64, Arc<Request>)>,
    /// Indicators of the keyboard.
    lights: u16,
    speed: Speed,
    /// The key that repeats, and when it does so next.
    held: Option<(Event, Instant)>,
    /// The last code was the first one of the pause key, which does not repeat.
    pause: bool,
    /// Until when `repeat` sleeps, if it does not sleep until it is called.
    alarm: Option<Instant>,
}

impl State {
    /// Who gets the events: who came last of the session at the console, or of any.
    fn reader(&self, console: u32) -> Option<u64> {
        let at_console = self.readers.iter().rev().find(|r| r.1 == console);
        at_console.or(self.readers.last()).map(|r| r.0)
    }
    /// As many records as fit in so many bytes.
    fn take(&mut self, kind: Kind, room: usize) -> Vec<u8> {
        let n = self.events.len().min(room / kind.record());
        self.events.drain(..n).flat_map(|e| e.record()).collect()
    }
    fn add(&mut self, e: Event) {
        if self.events.back_mut().is_some_and(|last| last.merge(&e)) {
        } else if self.events.len() < ROOM {
            self.events.push_back(e);
        }
    }
    /// Notes which key repeats now: the last one that went down, until it goes up. True if `repeat`
    /// has to be called.
    fn hold(&mut self, e: Event, now: Instant) -> bool {
        let Event::Key { code, flags } = e else { return false };
        let second = std::mem::replace(&mut self.pause, flags & (E1 | BREAK) == E1);
        if flags & BREAK != 0 {
            let key = Event::Key { code, flags: flags & !BREAK };
            self.held = self.held.filter(|h| h.0 != key);
            return false;
        }
        let due = now + self.speed.delay();
        self.held = (!second && !self.pause).then_some((e, due));
        self.held.is_some() && self.alarm.is_none_or(|a| a > due)
    }
    /// Repeats the key if it is time to. Returns when it is next.
    fn repeat(&mut self, now: Instant) -> Option<Instant> {
        if let Some((e, due)) = self.held
            && due <= now
        {
            // Not before the last one was read: else they still come when the key is up.
            if self.events.back() != Some(&e) {
                self.add(e);
            }
            let next = due + self.speed.period();
            self.held = Some((e, if next > now { next } else { now + self.speed.period() }));
        }
        self.alarm = self.held.map(|h| h.1);
        self.alarm
    }
    fn serve(&mut self, kind: Kind, console: u32) -> Vec<Arc<Request>> {
        let mut done = vec![];
        let reader = self.reader(console);
        while !self.events.is_empty()
            && let Some(i) = self.waiting.iter().position(|w| Some(w.0) == reader)
        {
            let r = self.waiting.remove(i).1;
            let data = self.take(kind, r.len);
            r.settle(SUCCESS, data.len() as u64, &data);
            done.push(r);
        }
        done
    }
}

#[derive(Default)]
pub struct Input {
    devices: [Mutex<State>; 2],
    next: AtomicU64,
    /// Rings when somebody waits for events.
    bell: Bell,
    /// Rings for the thread that repeats keys, which is there from the first key on.
    held: Bell,
    repeats: AtomicBool,
    /// The DEVICE_OBJECTs, which files of drivers lead to.
    pub objects: [AtomicU64; 2],
}
fn state(kind: Kind) -> &'static Mutex<State> {
    &kernel().input.devices[kind as usize]
}
/// The session at the console.
fn console() -> u32 {
    kernel().shared.get().map_or(0, |s| unsafe { vm::read(s.1 + crate::boot::ACTIVE_CONSOLE) })
}

/// Gives an event to whoever reads, now or later.
pub fn push(e: Event) {
    let kind = e.kind();
    note!("input: {e:?}");
    let (call, done) = {
        let mut s = state(kind).lock();
        s.add(e);
        (s.hold(e, Instant::now()), s.serve(kind, console()))
    };
    io::finish(done);
    if call {
        let input = &kernel().input;
        input.held.ring();
        if !input.repeats.swap(true, AcqRel) && !host_thread(1 << 20, repeat) {
            gap!("there is no thread to repeat keys");
        }
    }
}
/// Repeats keys. It sleeps for as long as none is held.
fn repeat() {
    let bell = &kernel().input.held;
    loop {
        let n = bell.count();
        let (next, done) = {
            let mut s = state(Kind::Keyboard).lock();
            (s.repeat(Instant::now()), s.serve(Kind::Keyboard, console()))
        };
        io::finish(done);
        bell.sleep(n, next);
    }
}

/// An open file of a device.
pub struct End {
    pub kind: Kind,
    id: u64,
    /// Only drivers get to see what is typed.
    trusted: bool,
    pub io: Io,
}
impl End {
    /// The DEVICE_OBJECT, or 0.
    pub fn object(&self) -> u64 {
        kernel().input.objects[self.kind as usize].load(Acquire)
    }
}
impl Device for End {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut s = state(self.kind).lock();
        let Some(i) = s.waiting.iter().position(|w| Arc::ptr_eq(&w.1, r)) else { return vec![] };
        let r = s.waiting.remove(i).1;
        r.settle(status, 0, &[]);
        vec![r]
    }
}

/// Opens one of the devices, if the path leads there.
pub fn open(cx: &mut Cx, path: &str, options: u32) -> Result<Option<Status>> {
    // Links of device interfaces have the class at the end.
    if !path.ends_with('}') && Kind::of(path).is_none() {
        return Ok(None);
    }
    let Some(kind) = Kind::of(&tables().follow(path, true)) else { return Ok(None) };
    let has = super::device_security::admit(kind.device(), cx.d(1))?;
    // The window system has it for itself.
    if !crate::km::is_caller() && cx.d(1) & 0xC000_0003 != 0 {
        return Err(ACCESS_DENIED);
    }
    let e = End {
        kind,
        id: kernel().input.next.fetch_add(1, Relaxed),
        trusted: crate::km::is_caller(),
        io: Io::new(options),
    };
    note!("opens {kind:?}, {} for what comes from it", if e.trusted { "also" } else { "not" });
    // FILE_READ_DATA: drivers also open it only to ask for its properties.
    let (id, reads) = (e.id, e.trusted && cx.d(1) & 1 != 0);
    let flags = Attributes::read(cx.a(2)).handle();
    let h = ob::create_as(Object::Input(e.into()), None, has, flags)?.0;
    if reads {
        let mut s = state(kind).lock();
        if s.readers.is_empty() {
            // Meant for nobody who is there now.
            s.events.clear();
        }
        s.readers.push((id, me().session.load(Relaxed)));
    }
    cx.put(0, h);
    // FILE_OPENED
    cx.put(3, [0u64, 1]);
    Ok(Some(SUCCESS))
}
/// The last handle is gone. Returns requests of others that have ended, as they are next.
pub fn closed(e: &End) -> Vec<Arc<Request>> {
    let mut s = state(e.kind).lock();
    s.readers.retain(|r| r.0 != e.id);
    s.serve(e.kind, console())
}

pub fn read(cx: &mut Cx, c: Call, e: &Arc<End>) -> Result<Status> {
    let (buf, len) = (cx.a(5), cx.d(6) as usize);
    if !e.trusted {
        return c.end(cx, Err(PRIVILEGE_NOT_HELD));
    }
    if len == 0 {
        return c.end(cx, Ok((SUCCESS, 0)));
    }
    if len < e.kind.record() {
        return c.end(cx, Err(BUFFER_TOO_SMALL));
    }
    c.run(cx, e.clone(), (buf, len), (None, false), |r| {
        let data = {
            let mut s = state(e.kind).lock();
            let first = s.reader(console()) == Some(e.id) && !s.waiting.iter().any(|w| w.0 == e.id);
            let data = if first { s.take(e.kind, len) } else { vec![] };
            if data.is_empty() {
                if let Some(r) = r {
                    s.waiting.push((e.id, r.clone()));
                    kernel().input.bell.ring();
                }
                return Err(PENDING);
            }
            data
        };
        unsafe { vm::store(buf, &data) };
        Ok((SUCCESS, data.len() as u64))
    })
}

/// Serves a device control.
pub fn control(cx: &mut Cx) -> Result<Status> {
    let Object::Input(e) = ob::get(cx.a(0))? else { return Err(OBJECT_TYPE_MISMATCH) };
    let input = if cx.a(6) == 0 { vec![] } else { unsafe { vm::bytes(cx.a(6), cx.d(7) as usize) } };
    let b = answer(e.kind, cx.d(5), &input)?;
    if (cx.d(9) as usize) < b.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(8), &b) };
    put(cx.a(4), [0, b.len() as u64]);
    Ok(SUCCESS)
}

const fn keyboard(function: u32) -> u32 {
    0xB_0000 | function << 2
}
const MOUSE_ATTRIBUTES: u32 = 0xF_0000;

/// What a device says to a control code.
pub fn answer(kind: Kind, code: u32, input: &[u8]) -> Result<Vec<u8>> {
    const ATTRIBUTES: u32 = keyboard(0);
    const SET_REPEAT: u32 = keyboard(1);
    const SET_LIGHTS: u32 = keyboard(2);
    const REPEAT: u32 = keyboard(8);
    const LIGHTS: u32 = keyboard(0x10);
    const KEYS_WITH_LIGHTS: u32 = keyboard(0x20);
    // A HID device resets itself.
    const RESET_NOTIFICATION: u32 = keyboard(140) | 3;
    let word = |i: usize| input.get(2 * i..2 * i + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or(BUFFER_TOO_SMALL);
    let b = Blob::default();
    Ok(match (kind, code) {
        (Kind::Keyboard, ATTRIBUTES) => {
            // An enhanced keyboard: type and subtype, scan codes of set 1, keys for functions,
            // lights, keys, queue; and the limits for repetition: unit, rate, delay.
            b.b(4).b(0).w(1).w(12).w(3).w(104).w(0).d(ROOM as u32).w(0).w(SLOWEST.rate).w(FASTEST.delay).w(0).w(FASTEST.rate).w(SLOWEST.delay).0
        }
        (Kind::Keyboard, SET_REPEAT) => {
            let speed = Speed { rate: word(1)?, delay: word(2)? };
            note!("keys repeat {} times a second after {} ms", speed.rate, speed.delay);
            state(kind).lock().speed = speed;
            vec![]
        }
        (Kind::Keyboard, SET_LIGHTS) => {
            let lights = word(1)?;
            note!("lights of the keyboard: {lights:#x}");
            state(kind).lock().lights = lights;
            vec![]
        }
        (Kind::Keyboard, REPEAT) => {
            let Speed { rate, delay } = state(kind).lock().speed;
            b.w(0).w(rate).w(delay).0
        }
        (Kind::Keyboard, LIGHTS) => b.w(0).w(state(kind).lock().lights).0,
        // Scroll, number and capitals lock.
        (Kind::Keyboard, KEYS_WITH_LIGHTS) => b.w(3).w(0x46).w(1).w(0x45).w(2).w(0x3A).w(4).0,
        // A wheel mouse: with a second wheel, five buttons, samples per second, queue.
        (Kind::Mouse, MOUSE_ATTRIBUTES) => b.w(0x8100).w(5).w(125).w(0).d(ROOM as u32).0,
        (_, RESET_NOTIFICATION) => return Err(INVALID_DEVICE_REQUEST),
        _ => {
            gap!("{kind:?}: device control {code:#x}");
            return Err(INVALID_DEVICE_REQUEST);
        }
    })
}

/// A line of a script.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Do(Event),
    Sleep(u64),
    /// The screen gets this size, and so many pixels in an inch.
    Screen((u32, u32), u32),
    /// Until somebody reads from the device.
    Wait(Kind),
}

/// Reads a line; `None` if nothing is on it. Places are in pixels of a screen of this size.
fn parse(line: &str, screen: (u32, u32)) -> std::result::Result<Option<Step>, &'static str> {
    let line = line.split('#').next().unwrap_or_default();
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |w: &str| w.parse::<i32>().map_err(|_| "not a number");
    let amount = |w: &str| w.parse::<i16>().map_err(|_| "not a number of a wheel");
    let up = |w: &str| match w {
        "down" => Ok(0),
        "up" => Ok(1),
        _ => Err("neither down nor up"),
    };
    Ok(Some(match words[..] {
        [] => return Ok(None),
        ["key", code, how] => {
            let n = u32::from_str_radix(code, 16).map_err(|_| "not a hexadecimal scan code")?;
            let prefix = match n >> 8 {
                0 => 0,
                0xE0 => E0,
                0xE1 => E1,
                _ => return Err("not a scan code of set 1"),
            };
            if !(1..0x80).contains(&(n & 0xFF)) {
                return Err("not a scan code of set 1");
            }
            Step::Do(Event::Key { code: n as u16 & 0xFF, flags: prefix | up(how)? * BREAK })
        }
        ["move", "by", x, y] => Step::Do(Event::by(number(x)?, number(y)?)),
        ["move", x, y] => Step::Do(Event::at((number(x)?, number(y)?), screen)),
        ["button", which, how] => {
            let b = match which {
                "left" => LEFT,
                "right" => RIGHT,
                "middle" => MIDDLE,
                "x1" => X1,
                "x2" => X2,
                _ => return Err("no such button"),
            };
            Step::Do(Event::press(b << up(how)?, 0))
        }
        ["wheel", n] => Step::Do(Event::press(WHEEL, amount(n)?)),
        ["hwheel", n] => Step::Do(Event::press(TILT, amount(n)?)),
        ["sleep", n] => Step::Sleep(n.parse().map_err(|_| "not a time in milliseconds")?),
        ["screen", size] => screen::read(size).map(|(size, dpi)| Step::Screen(size, dpi)).ok_or("not a size")?,
        ["wait", "keyboard"] => Step::Wait(Kind::Keyboard),
        ["wait", "mouse"] => Step::Wait(Kind::Mouse),
        _ => return Err("not known"),
    }))
}

fn wait(kind: Kind) {
    let bell = &kernel().input.bell;
    loop {
        let n = bell.count();
        let ready = {
            let s = state(kind).lock();
            let reader = s.reader(console());
            s.waiting.iter().any(|w| Some(w.0) == reader)
        };
        if ready {
            return;
        }
        bell.sleep(n, None);
    }
}

fn follow(path: &str) -> std::io::Result<()> {
    let size = &kernel().screen_size;
    loop {
        // Opening a pipe waits for somebody to write to it.
        let f = std::fs::File::open(path)?;
        let again = f.metadata()?.file_type().is_fifo();
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let line = line?;
            match parse(&line, size.now()) {
                Ok(None) => {}
                Ok(Some(Step::Do(e))) => push(e),
                Ok(Some(Step::Sleep(ms))) => std::thread::sleep(Duration::from_millis(ms)),
                Ok(Some(Step::Wait(k))) => wait(k),
                Ok(Some(Step::Screen(size, dpi))) => {
                    if !screen::change(size, dpi) {
                        say!("wkernel: input, line {}: the screen changes only with --own-display", i + 1);
                    }
                }
                Err(why) => say!("wkernel: input, line {}: {why}: {line}", i + 1),
            }
        }
        // Nobody is there any more to say that a key goes up.
        state(Kind::Keyboard).lock().held = None;
        if !again {
            return Ok(());
        }
    }
}

/// Does what one line of a script says, if it is something a person could do.
pub fn line(text: &str) -> std::result::Result<(), &'static str> {
    match parse(text, kernel().screen_size.now())? {
        Some(Step::Do(e)) => push(e),
        Some(_) => return Err("only for scripts"),
        None => {}
    }
    Ok(())
}

/// Starts to take events from a file, or from a named pipe for as long as the system runs.
pub fn start(path: String) {
    host_thread(1 << 20, move || {
        if let Err(e) = follow(&path) {
            say!("wkernel: no more input from {path}: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: (u32, u32) = (1280, 800);
    fn event(line: &str) -> Event {
        match parse(line, SCREEN) {
            Ok(Some(Step::Do(e))) => e,
            r => panic!("{line}: {r:?}"),
        }
    }

    #[test]
    fn keys() {
        assert_eq!(event("key 1e down"), Event::Key { code: 0x1E, flags: 0 });
        assert_eq!(event("  key E048 up  # arrow"), Event::Key { code: 0x48, flags: E0 | BREAK });
        assert_eq!(event("key e11d down"), Event::Key { code: 0x1D, flags: E1 });
    }

    #[test]
    fn mouse() {
        let press = |buttons, data| Event::Mouse { flags: 0, buttons, data, x: 0, y: 0 };
        assert_eq!(event("button left down"), press(1, 0));
        assert_eq!(event("button left up"), press(2, 0));
        assert_eq!(event("button x2 up"), press(0x200, 0));
        assert_eq!(event("wheel -120"), press(0x400, -120));
        assert_eq!(event("hwheel 120"), press(0x800, 120));
        assert_eq!(event("move by -3 4"), Event::Mouse { flags: 0, buttons: 0, data: 0, x: -3, y: 4 });
    }

    #[test]
    fn places_come_back_as_their_pixel() {
        for (w, h) in [SCREEN, (1920, 1080), (1, 1)] {
            for x in 0..w as i32 {
                let Event::Mouse { flags: ABSOLUTE, x: got, .. } = Event::at((x, 0), (w, h)) else { panic!() };
                assert_eq!(i64::from(got) * i64::from(w) / 65536, x.into());
                assert_eq!(i64::from(got) * i64::from(w) / 65535, x.into());
            }
        }
        let Event::Mouse { x: 0, y: 65535, .. } = Event::at((-5, 5000), SCREEN) else { panic!() };
    }

    #[test]
    fn other_lines() {
        assert_eq!(parse("", SCREEN), Ok(None));
        assert_eq!(parse(" # nothing", SCREEN), Ok(None));
        assert_eq!(parse("sleep 500", SCREEN), Ok(Some(Step::Sleep(500))));
        assert_eq!(parse("screen 1080x2340@420", SCREEN), Ok(Some(Step::Screen((1080, 2340), 420))));
        assert_eq!(parse("wait mouse", SCREEN), Ok(Some(Step::Wait(Kind::Mouse))));
        for bad in [
            "key", "key 1e", "key xx down", "key 9e down", "key 0 up", "key e21e up", "key 1e left", "move 1",
            "move a b", "move by 1", "button top down", "wheel 40000", "sleep -1", "wait window", "jump", "screen 1x1", "screen",
        ] {
            assert!(parse(bad, SCREEN).is_err(), "{bad}");
        }
    }

    #[test]
    fn records() {
        assert_eq!(event("key e048 up").record(), [0, 0, 0x48, 0, 3, 0, 0, 0, 0, 0, 0, 0]);
        let e = Event::Mouse { flags: ABSOLUTE, buttons: WHEEL, data: -120, x: 0x1234, y: -2 };
        let r = e.record();
        assert_eq!(r.len(), Kind::Mouse.record());
        assert_eq!(r[..8], [0, 0, 1, 0, 0, 4, 0x88, 0xFF]);
        assert_eq!(r[8..], [0, 0, 0, 0, 0x34, 0x12, 0, 0, 0xFE, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        assert_eq!(event("key 1 down").record().len(), Kind::Keyboard.record());
    }

    #[test]
    fn movements_merge_and_the_rest_keeps_its_order() {
        let mut s = State::default();
        for l in ["move by 1 1", "move by 2 -5", "button left down", "move by 1 0", "move 5 5", "move 6 6"] {
            s.add(event(l));
        }
        let all: Vec<_> = s.events.iter().copied().collect();
        assert_eq!(all, [Event::by(3, -4), event("button left down"), Event::by(1, 0), event("move 6 6")]);
        for _ in 0..2 * ROOM {
            s.add(event("wheel 120"));
        }
        assert_eq!(s.events.len(), ROOM);
        // Only whole records.
        assert_eq!(s.take(Kind::Mouse, 24 * 3 + 23).len(), 24 * 3);
        assert_eq!(s.events.len(), ROOM - 3);
    }

    #[test]
    fn a_key_repeats_while_it_is_held() {
        let (mut s, start) = (State { speed: Speed { rate: 10, delay: 500 }, ..Default::default() }, Instant::now());
        let at = |ms| start + Duration::from_millis(ms);
        // Each line at its time; then how often a reader gets a key until the next one.
        let mut run = |line: &str, from: u64, to: u64| {
            s.hold(event(line), at(from));
            let mut got = vec![];
            for t in from..to {
                s.repeat(at(t));
                got.extend(s.events.drain(..).map(|e| (t, e)));
            }
            got
        };
        let (a, b) = (event("key 1e down"), event("key e048 down"));
        assert_eq!(run("key 1e down", 0, 750), [(500, a), (600, a), (700, a)]);
        // The last one that went down counts, whatever goes up besides.
        assert_eq!(run("key e048 down", 750, 1300), [(1250, b)]);
        assert_eq!(run("key 1e up", 1300, 1400), [(1350, b)]);
        assert_eq!(run("key 48 up", 1400, 1500), [(1450, b)]);
        assert_eq!(run("key e048 up", 1500, 5000), []);
        for l in ["key e11d down", "key 45 down", "key e11d up", "key 45 up"] {
            assert_eq!(run(l, 5000, 7000), [], "{l}");
        }
        assert_eq!(run("key 45 down", 7000, 7501).len(), 1);
    }

    #[test]
    fn repeats_do_not_pile_up_and_nothing_wakes_without_a_key() {
        let (mut s, start) = (State::default(), Instant::now());
        let at = |ms| start + Duration::from_millis(ms);
        assert_eq!(s.repeat(at(0)), None);
        assert!(s.hold(event("key 1e down"), at(0)));
        assert_eq!(s.repeat(at(0)), Some(at(250)));
        // It sleeps less than that already.
        assert!(!s.hold(event("key 1f down"), at(10)));
        for t in 250..2000 {
            s.repeat(at(t));
        }
        assert_eq!(s.events.len(), 1);
        // After a long time there is one and not all that were missed.
        s.events.clear();
        s.repeat(at(60000));
        assert_eq!((s.repeat(at(60000)) >= Some(at(60000)), s.events.len()), (true, 1));
        assert!(!s.hold(event("key 1f up"), at(60001)));
        assert_eq!(s.repeat(at(60001)), None);
        // What is out of range is the nearest that a keyboard can do.
        let speed = Speed { rate: 0, delay: 1 };
        assert_eq!((speed.period(), speed.delay()), (Duration::from_millis(500), Duration::from_millis(250)));
    }

    #[test]
    fn the_console_has_the_first_right_to_events() {
        let mut s = State::default();
        assert_eq!(s.reader(1), None);
        s.readers = vec![(7, 1), (8, 1), (9, 0)];
        assert_eq!((s.reader(1), s.reader(0), s.reader(5)), (Some(8), Some(9), Some(9)));
    }

    #[test]
    fn attributes_have_the_size_of_their_structures() {
        // KEYBOARD_ATTRIBUTES, MOUSE_ATTRIBUTES
        assert_eq!(answer(Kind::Keyboard, keyboard(0), &[]).map(|b| b.len()), Ok(28));
        assert_eq!(answer(Kind::Mouse, MOUSE_ATTRIBUTES, &[]).map(|b| b.len()), Ok(12));
    }
}
