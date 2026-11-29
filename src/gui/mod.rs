//! Графический интерфейс VC на egui/eframe.

pub mod app;
pub mod netmap;
pub mod pages;
pub mod theme;
pub mod web;
pub mod widgets;

use eframe::egui;

impl eframe::App for app::VcApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shutdown();
    }
}
