//! A window with the screen of a system that runs in wkernel, and the keyboard and mouse for it.
mod keys;
mod remote;

use remote::{Line, Picture, Remote, ask, key, pointer};
use sdl2::{
    event::{Event, WindowEvent},
    keyboard::{Mod, Scancode},
    mouse::MouseButton,
    pixels::PixelFormatEnum,
    rect::Rect,
    video::FullscreenType,
};
use std::{
    io::{ErrorKind, Write},
    sync::{Arc, Mutex},
};

const USE: &str = "\
Use: wkernel-window PLACE

PLACE is where wkernel, started with --vnc, listens: the path of a socket (with a slash), :N or
HOST:PORT. Of another machine, ssh brings the socket here:

    ssh -N -L 5901:/path/of/vnc.sock MACHINE
    wkernel-window :1

Ctrl+Alt+F: full screen. Ctrl+Alt+G: whether keys like Alt+Tab go to the system in the window.
Ctrl+Alt+End: Ctrl+Alt+Delete in the window.

The exit code is 0 when the window was closed, and 3 when the system has ended.";

const DELETE: u8 = 0xD3;

/// Something has changed in the picture.
struct Changed;
/// The other side has ended, or something is wrong with what it says.
struct Ended(Option<std::io::Error>);

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// What is held down, which nobody else would let go of.
struct Input {
    to: Arc<Mutex<Line>>,
    held: Vec<u8>,
    buttons: u8,
    at: (u16, u16),
}
impl Input {
    /// An error shows when the other thread reads.
    fn say(&self, b: &[u8]) {
        _ = self.to.lock().unwrap().write_all(b);
    }
    fn key(&mut self, code: u8, down: bool) {
        if down && !self.held.contains(&code) {
            self.held.push(code);
        } else if !down {
            // Not one whose press went elsewhere.
            let Some(i) = self.held.iter().position(|c| *c == code) else { return };
            self.held.remove(i);
        }
        self.say(&key(code, down));
    }
    fn pointer(&self) {
        self.say(&pointer(self.buttons, self.at.0, self.at.1));
    }
    fn let_go(&mut self) {
        for code in std::mem::take(&mut self.held) {
            self.say(&key(code, false));
        }
        if std::mem::take(&mut self.buttons) != 0 {
            self.pointer();
        }
    }
    /// A turn of the wheel is a press of button 4, 5, 6 or 7.
    fn turn(&self, by: i32, back: u8, on: u8) {
        for _ in 0..by.unsigned_abs().min(10) {
            self.say(&pointer(self.buttons | if by > 0 { on } else { back }, self.at.0, self.at.1));
            self.pointer();
        }
    }
}

fn bit(b: MouseButton) -> u8 {
    match b {
        MouseButton::Left => 1,
        MouseButton::Middle => 2,
        MouseButton::Right => 4,
        _ => 0,
    }
}

/// Keeps the picture as it is over there, until the end.
fn follow(
    mut from: Remote<std::io::BufReader<Line>>,
    picture: &Mutex<Picture>,
    to: &Mutex<Line>,
    mut size: (usize, usize),
    changed: impl Fn(),
) -> std::io::Result<()> {
    to.lock().unwrap().write_all(&ask(false, size.0, size.1))?;
    loop {
        from.update(&mut size, &mut |f| f(&mut picture.lock().unwrap()))?;
        changed();
        to.lock().unwrap().write_all(&ask(true, size.0, size.1))?;
    }
}

/// Whether the system has ended, and not only the window was closed.
fn run(place: &str) -> Result<bool> {
    let (from, picture, to) = Remote::connect(place).map_err(|e| format!("{place}: {e}"))?;
    let (mut w, mut h) = (picture.w, picture.h);
    let (picture, to) = (Arc::new(Mutex::new(picture)), Arc::new(Mutex::new(to)));
    // How to get the keyboard back has to be in sight.
    let name = if from.name.is_empty() { place.to_string() } else { from.name.clone() };
    let title = |grab| format!("{name} - Ctrl+Alt+G {} Alt+Tab and the like", if grab { "frees" } else { "takes" });

    sdl2::hint::set("SDL_RENDER_SCALE_QUALITY", "linear");
    let sdl = sdl2::init()?;
    let (video, events) = (sdl.video()?, sdl.event()?);
    let mut window = video.window(&title(true), w as u32, h as u32).position_centered().resizable().allow_highdpi().build()?;
    window.set_keyboard_grab(true);
    let mut canvas = window.into_canvas().build()?;
    // Keeps the shape of the picture, and gives the places of the mouse as those in the picture.
    canvas.set_logical_size(w as u32, h as u32)?;
    let textures = canvas.texture_creator();
    let mut shown = textures.create_texture_streaming(PixelFormatEnum::RGB888, w as u32, h as u32)?;
    // The picture has one already.
    sdl.mouse().show_cursor(false);
    video.text_input().stop();

    events.register_custom_event::<Changed>()?;
    events.register_custom_event::<Ended>()?;
    let sender = events.event_sender();
    std::thread::spawn({
        let (picture, to) = (picture.clone(), to.clone());
        move || {
            let end = follow(from, &picture, &to, (w, h), || _ = sender.push_custom_event(Changed));
            let wrong = |e: &std::io::Error| e.kind() != ErrorKind::UnexpectedEof;
            _ = sender.push_custom_event(Ended(end.err().filter(wrong)));
        }
    });

    let mut input = Input { to, held: vec![], buttons: 0, at: (0, 0) };
    let mut pump = sdl.event_pump()?;
    loop {
        // All that has come, and then one picture. Of movements only the last is sent.
        let (mut draw, mut moved) = (false, false);
        let mut next = Some(pump.wait_event());
        while let Some(e) = next {
            if e.is_user_event() {
                if let Some(Ended(why)) = e.as_user_event_type() {
                    return why.map_or(Ok(true), |e| Err(format!("{place}: {e}").into()));
                }
                draw = true;
            }
            if let Event::MouseMotion { x, y, .. } = e {
                input.at = (x.clamp(0, w as i32 - 1) as u16, y.clamp(0, h as i32 - 1) as u16);
                moved = true;
            } else if std::mem::take(&mut moved) {
                input.pointer();
            }
            match e {
                Event::Quit { .. } => {
                    input.let_go();
                    return Ok(false);
                }
                Event::Window { win_event: WindowEvent::FocusLost, .. } => input.let_go(),
                Event::Window { win_event: WindowEvent::Exposed | WindowEvent::SizeChanged(..), .. } => draw = true,
                Event::KeyDown { scancode: Some(at), keymod, repeat, .. } => {
                    let ours = keymod.intersects(Mod::LCTRLMOD | Mod::RCTRLMOD) && keymod.intersects(Mod::LALTMOD);
                    let window = canvas.window_mut();
                    match at {
                        Scancode::F if ours && !repeat => {
                            input.let_go();
                            let full = window.fullscreen_state() != FullscreenType::Off;
                            window.set_fullscreen(if full { FullscreenType::Off } else { FullscreenType::Desktop })?;
                        }
                        Scancode::G if ours && !repeat => {
                            input.let_go();
                            window.set_keyboard_grab(!window.keyboard_grab());
                            window.set_title(&title(window.keyboard_grab()))?;
                        }
                        Scancode::F | Scancode::G if ours => {}
                        Scancode::End if ours => {
                            input.key(DELETE, true);
                            input.key(DELETE, false);
                        }
                        // The system at the other end repeats keys as it is set there.
                        _ if repeat => {}
                        _ => _ = keys::code(at as i32).map(|c| input.key(c, true)),
                    }
                }
                Event::KeyUp { scancode: Some(at), .. } => _ = keys::code(at as i32).map(|c| input.key(c, false)),
                Event::MouseButtonDown { mouse_btn, .. } => {
                    input.buttons |= bit(mouse_btn);
                    input.pointer();
                }
                Event::MouseButtonUp { mouse_btn, .. } => {
                    input.buttons &= !bit(mouse_btn);
                    input.pointer();
                }
                Event::MouseWheel { x, y, .. } => {
                    input.turn(y, 1 << 4, 1 << 3);
                    input.turn(x, 1 << 5, 1 << 6);
                }
                _ => {}
            }
            next = pump.poll_event();
        }
        if moved {
            input.pointer();
        }
        if draw {
            {
                let mut p = picture.lock().unwrap();
                if (p.w, p.h) != (w, h) {
                    (w, h) = (p.w, p.h);
                    if canvas.window().fullscreen_state() == FullscreenType::Off {
                        canvas.window_mut().set_size(w as u32, h as u32)?;
                    }
                    canvas.set_logical_size(w as u32, h as u32)?;
                    shown = textures.create_texture_streaming(PixelFormatEnum::RGB888, w as u32, h as u32)?;
                }
                let line = p.line();
                let (top, end) = std::mem::replace(&mut p.new, (usize::MAX, 0));
                if top < end {
                    let part = Rect::new(0, top as i32, w as u32, (end - top) as u32);
                    shown.update(part, &p.pixels[top * line..end * line], line)?;
                }
            }
            canvas.clear();
            canvas.copy(&shown, None, None)?;
            canvas.present();
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(place), None) = (args.next().filter(|a| !a.starts_with('-')), args.next()) else {
        eprintln!("{USE}");
        std::process::exit(2);
    };
    match run(&place) {
        Ok(false) => {}
        Ok(true) => std::process::exit(3),
        Err(e) => {
            eprintln!("wkernel-window: {e}");
            std::process::exit(1);
        }
    }
}
