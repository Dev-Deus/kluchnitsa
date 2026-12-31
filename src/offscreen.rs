//! Для разработки: окно без окна. Программа рисует себя в картинку и выполняет шаги из файла
//! (`--steps`), на экране при этом ничего не появляется. В готовую сборку не входит.
//!
//! Шаги, по одному в строке: `click x,y`, `dbl x,y`, `move x,y`, `wheel x,y,-3`, `key enter`,
//! `type текст`, `wait мс`, `size 1240x940`, `shot путь.png`, `open путь;путь` — картинки с QR,
//! как после выбора файлов.

use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{EventLoopProxy, Key, Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{EventLoopError, LogicalPosition, PhysicalSize, PlatformError, Rgb8Pixel, SharedString};

type Task = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
struct Queue(Arc<Mutex<VecDeque<Task>>>);

impl EventLoopProxy for Queue {
    fn quit_event_loop(&self) -> Result<(), EventLoopError> {
        Ok(())
    }

    fn invoke_from_event_loop(&self, task: Task) -> Result<(), EventLoopError> {
        self.0.lock().unwrap().push_back(task);
        Ok(())
    }
}

struct Hidden {
    window: Rc<MinimalSoftwareWindow>,
    queue: Queue,
    started: Instant,
}

impl Platform for Hidden {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }

    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(self.queue.clone()))
    }

    fn duration_since_start(&self) -> Duration {
        self.started.elapsed()
    }

    fn debug_log(&self, text: core::fmt::Arguments) {
        eprintln!("{text}");
    }
}

pub struct Screen {
    window: Rc<MinimalSoftwareWindow>,
    queue: Queue,
    mouse: Cell<LogicalPosition>,
}

/// Вызывать до создания окна.
pub fn install() -> Result<Screen> {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let queue = Queue::default();
    slint::platform::set_platform(Box::new(Hidden { window: window.clone(), queue: queue.clone(), started: Instant::now() })).map_err(|e| anyhow!("{e}"))?;
    Ok(Screen { window, queue, mouse: Cell::new(LogicalPosition::new(0., 0.)) })
}

impl Screen {
    pub fn play(&self, steps: &Path) -> Result<()> {
        self.window.set_size(PhysicalSize::new(1240, 940));
        self.send(WindowEvent::WindowActiveChanged(true));
        self.wait(300);
        for step in std::fs::read_to_string(steps).context("нет файла с шагами")?.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (what, arg) = step.split_once(' ').unwrap_or((step, ""));
            self.step(what, arg).with_context(|| step.to_string())?;
        }
        Ok(())
    }

    fn step(&self, what: &str, arg: &str) -> Result<()> {
        let numbers = || arg.split([',', 'x']).map(|n| n.trim().parse::<f32>()).collect::<Result<Vec<_>, _>>();
        match what {
            "click" | "dbl" | "move" => {
                let at = numbers()?;
                self.aim(&at)?;
                for _ in 0..[("move", 0), ("click", 1), ("dbl", 2)].iter().find(|(n, _)| *n == what).map_or(0, |(_, n)| *n) {
                    let (position, button) = (self.mouse.get(), PointerEventButton::Left);
                    self.send(WindowEvent::PointerPressed { position, button });
                    self.wait(40);
                    self.send(WindowEvent::PointerReleased { position, button });
                    self.wait(60);
                }
            }
            "wheel" => {
                let at = numbers()?;
                self.aim(&at)?;
                let delta_y = at.get(2).copied().unwrap_or(-1.) * 60.;
                self.send(WindowEvent::PointerScrolled { position: self.mouse.get(), delta_x: 0., delta_y });
            }
            "key" => {
                let key = match arg {
                    "enter" => Key::Return,
                    "esc" => Key::Escape,
                    "tab" => Key::Tab,
                    "up" => Key::UpArrow,
                    "down" => Key::DownArrow,
                    "space" => Key::Space,
                    "backspace" => Key::Backspace,
                    _ => bail!("неизвестная клавиша"),
                };
                self.press(key.into());
            }
            "type" => arg.chars().for_each(|c| self.press(c.into())),
            "wait" => self.wait(arg.parse()?),
            "size" => {
                let size = numbers()?;
                let [w, h] = size[..] else { bail!("нужен размер ШxВ") };
                self.window.set_size(PhysicalSize::new(w as u32, h as u32));
            }
            "open" => {
                let files: Vec<PathBuf> = arg.split(';').map(PathBuf::from).collect();
                crate::with_app(move |_, ui| crate::codes::read_later(ui, move || crate::codes::read_files(&files)));
            }
            "shot" => {
                self.wait(250);
                self.shot(Path::new(arg))?;
            }
            _ => bail!("неизвестный шаг"),
        }
        self.wait(60);
        Ok(())
    }

    fn aim(&self, at: &[f32]) -> Result<()> {
        let [x, y, ..] = at[..] else { bail!("нужны координаты x,y") };
        self.mouse.set(LogicalPosition::new(x, y));
        self.send(WindowEvent::PointerMoved { position: self.mouse.get() });
        self.wait(30);
        Ok(())
    }

    fn press(&self, text: SharedString) {
        self.send(WindowEvent::KeyPressed { text: text.clone() });
        self.send(WindowEvent::KeyReleased { text });
        self.wait(15);
    }

    fn send(&self, event: WindowEvent) {
        self.window.dispatch_event(event);
    }

    /// Время идёт по-настоящему: таймеры, анимации и фоновые потоки работают как в окне.
    fn wait(&self, ms: u64) {
        let until = Instant::now() + Duration::from_millis(ms);
        loop {
            slint::platform::update_timers_and_animations();
            loop {
                let task = self.queue.0.lock().unwrap().pop_front();
                let Some(task) = task else { break };
                task();
            }
            self.draw();
            if Instant::now() >= until {
                return;
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    }

    /// Раскладка и прокрутка пересчитываются при рисовании, поэтому рисуем и между шагами.
    fn draw(&self) -> Option<slint::SharedPixelBuffer<Rgb8Pixel>> {
        let size = self.window.size();
        let mut out = None;
        self.window.draw_if_needed(|renderer| {
            let mut picture = slint::SharedPixelBuffer::<Rgb8Pixel>::new(size.width, size.height);
            renderer.render(picture.make_mut_slice(), size.width as usize);
            out = Some(picture);
        });
        out
    }

    fn shot(&self, path: &Path) -> Result<()> {
        self.window.request_redraw();
        let picture = self.draw().context("окно не нарисовалось")?;
        image::save_buffer(path, picture.as_bytes(), picture.width(), picture.height(), image::ColorType::Rgb8).context("снимок не записался")
    }
}