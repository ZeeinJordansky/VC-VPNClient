//! Отрисовка страниц, диалогов и уведомлений.

use super::app::{AppUpdate, Conn, Dialog, LogKind, Page, PingState, ToastKind, VcApp};
use super::netmap;
use super::theme::{self, Palette, strong};
use super::widgets::{self, Icon, PowerState};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, RichText, Sense, Stroke, Ui, vec2};
use vc::cores::Choice;
use vc::model::{CloseBehavior, CoreKind, EngineProfile, LOG_LEVELS, PingMode, Theme, VpnMode};

/// Действия, собранные во время отрисовки списков и применяемые после неё
/// (чтобы не держать заимствование данных во время изменения).
enum Action {
    Select(String),
    SelectAndConnect(String),
    Ping(String),
    Edit(String),
    AskDeleteServer(String),
    CopyLink(String),
    UpdateSub(String),
    ViewSubscription(String),
    AskDeleteSub(String),
    CopySubUrl(String),
}

const SIDEBAR_W: f32 = 212.0;
const TITLEBAR_HEIGHT: f32 = 40.0;
const CAPTION_BUTTON_WIDTH: f32 = 46.0;

#[derive(Clone, Copy)]
enum CaptionButton {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn caption_outline(painter: &egui::Painter, rect: egui::Rect, stroke: Stroke) {
    let left = rect.min.x;
    let top = rect.min.y;
    let right = rect.max.x;
    let bottom = rect.max.y;
    painter.line_segment([egui::pos2(left, top), egui::pos2(right, top)], stroke);
    painter.line_segment([egui::pos2(right, top), egui::pos2(right, bottom)], stroke);
    painter.line_segment([egui::pos2(right, bottom), egui::pos2(left, bottom)], stroke);
    painter.line_segment([egui::pos2(left, bottom), egui::pos2(left, top)], stroke);
}

fn caption_button(ui: &mut Ui, p: &Palette, kind: CaptionButton, tooltip: &str) -> bool {
    let response = ui.allocate_response(vec2(CAPTION_BUTTON_WIDTH, TITLEBAR_HEIGHT), Sense::click());
    let rect = response.rect;
    let is_close = matches!(kind, CaptionButton::Close);
    let dark = p.bg.r() < 128;
    let background = if response.is_pointer_button_down_on() {
        if is_close { Color32::from_rgb(0xA4, 0x26, 0x1B) }
        else if dark { Color32::from_rgb(0x4A, 0x4A, 0x4A) }
        else { Color32::from_rgb(0xD5, 0xD5, 0xD5) }
    } else if response.hovered() {
        if is_close { Color32::from_rgb(0xC4, 0x2B, 0x1C) }
        else if dark { Color32::from_rgb(0x36, 0x36, 0x36) }
        else { Color32::from_rgb(0xE5, 0xE5, 0xE5) }
    } else {
        Color32::TRANSPARENT
    };

    let painter = ui.painter();
    if background != Color32::TRANSPARENT {
        painter.rect_filled(rect, egui::CornerRadius::same(0), background);
    }
    let ink = if is_close && response.hovered() { Color32::WHITE } else { p.text };
    let stroke = Stroke::new(1.15, ink);
    let center = rect.center();
    match kind {
        CaptionButton::Minimize => {
            painter.line_segment([center + vec2(-5.0, 4.0), center + vec2(5.0, 4.0)], stroke);
        }
        CaptionButton::Maximize => {
            caption_outline(painter, egui::Rect::from_center_size(center, vec2(10.0, 9.0)), stroke);
        }
        CaptionButton::Restore => {
            let back = egui::Rect::from_center_size(center + vec2(2.5, -2.5), vec2(9.0, 8.0));
            let front = egui::Rect::from_center_size(center + vec2(-2.5, 2.0), vec2(9.0, 8.0));
            caption_outline(painter, back, stroke);
            painter.rect_filled(front, egui::CornerRadius::same(0), if background == Color32::TRANSPARENT { p.sidebar } else { background });
            caption_outline(painter, front, stroke);
        }
        CaptionButton::Close => {
            painter.line_segment([center + vec2(-4.5, -4.5), center + vec2(4.5, 4.5)], stroke);
            painter.line_segment([center + vec2(4.5, -4.5), center + vec2(-4.5, 4.5)], stroke);
        }
    }

    let clicked = response.clicked();
    let _ = response.on_hover_text(tooltip);
    clicked
}

impl VcApp {
    pub fn draw(&mut self, ui: &mut Ui) {
        self.process_events();
        let p = self.palette();
        self.handle_global_paste(ui);

        if self.frame_applied != Some(self.settings.custom_window_frame) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Decorations(!self.settings.custom_window_frame));
            self.frame_applied = Some(self.settings.custom_window_frame);
            self.border_applied = false;
        }
        if self.settings.custom_window_frame {
            // Win32/DWM-стили меняются только при включении рамки, а не на каждом кадре.
            if !self.border_applied {
                vc::platform::apply_custom_window_border();
                self.border_applied = true;
            }
            self.custom_titlebar(ui, &p);
        } else {
            self.border_applied = false;
        }
        if self.settings.close_behavior == CloseBehavior::Tray && self.tray_controller.is_none() {
            match vc::platform::TrayController::start() {
                Ok(controller) => self.tray_controller = Some(controller),
                Err(error) => {
                    self.toast(format!("Не удалось включить системный трей: {error}"), ToastKind::Error);
                    self.settings.close_behavior = CloseBehavior::Exit;
                    self.save_settings_if_changed();
                }
            }
        } else if self.settings.close_behavior == CloseBehavior::Exit {
            self.tray_controller = None;
        }
        let close_requested = ui.ctx().input(|input| input.viewport().close_requested());
        if close_requested
            && self.settings.close_behavior == CloseBehavior::Tray
            && self.tray_controller.is_some()
            && !self.close_requested
            && !vc::platform::tray_exit_requested()
        {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        egui::Panel::left("vc-sidebar")
            .exact_size(SIDEBAR_W)
            .resizable(false)
            .frame(egui::Frame::new().fill(p.sidebar).inner_margin(egui::Margin::symmetric(12, 16)).stroke(Stroke::new(1.0, p.border)))
            .show(ui, |ui| self.sidebar(ui, &p));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin { left: 28, right: 28, top: 24, bottom: 16 }))
            .show(ui, |ui| match self.page {
                Page::Home => self.page_home(ui, &p),
                Page::Servers => self.page_servers(ui, &p),
                Page::Subscriptions => self.page_subscriptions(ui, &p),
                Page::Logs => self.page_logs(ui, &p),
                Page::Settings => self.page_settings(ui, &p),
            });

        self.dialogs(ui.ctx(), &p);
        self.toasts_ui(ui.ctx(), &p);

        if !ui.input(|i| i.pointer.any_down()) {
            self.save_settings_if_changed();
        }
        self.watch_session(ui.ctx());
        self.auto_tasks(ui.ctx());
        if self.close_requested {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn custom_titlebar(&mut self, root_ui: &mut Ui, p: &Palette) {
        egui::Panel::top("vc-custom-titlebar")
            .exact_size(TITLEBAR_HEIGHT)
            .frame(egui::Frame::new().fill(p.sidebar).stroke(Stroke::NONE).inner_margin(egui::Margin::same(0)))
            .show(root_ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                ui.horizontal(|ui| {
                    ui.set_height(TITLEBAR_HEIGHT);
                    ui.add_space(12.0);
                    if let Some(logo) = &self.logo {
                        ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(22.0, 22.0)));
                        ui.add_space(8.0);
                    }
                    ui.label(RichText::new("VC — VPNClient").font(strong(13.0)).color(p.text));

                    let drag_width = (ui.available_width() - CAPTION_BUTTON_WIDTH * 3.0).max(0.0);
                    let (_, rect) = ui.allocate_space(vec2(drag_width, TITLEBAR_HEIGHT));
                    let drag = ui.interact(rect, ui.scope_id().with("window-drag"), Sense::click_and_drag());
                    if drag.drag_started() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    if drag.double_clicked() {
                        let maximized = ui.ctx().input(|input| input.viewport().maximized.unwrap_or(false));
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                    }

                    let maximized = ui.ctx().input(|input| input.viewport().maximized.unwrap_or(false));
                    if caption_button(ui, p, CaptionButton::Minimize, "Свернуть") {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                    let maximize_button = if maximized { CaptionButton::Restore } else { CaptionButton::Maximize };
                    let maximize_tooltip = if maximized { "Восстановить" } else { "Развернуть" };
                    if caption_button(ui, p, maximize_button, maximize_tooltip) {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                    }
                    if caption_button(ui, p, CaptionButton::Close, "Закрыть") {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
    }

    /// Ctrl+V вне полей ввода — импорт ссылок из буфера обмена.
    fn handle_global_paste(&mut self, ui: &Ui) {
        if !matches!(self.dialog, Dialog::None) || ui.ctx().memory(|m| m.focused().is_some()) {
            return;
        }
        let pasted = ui.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Paste(t) => Some(t.clone()),
                _ => None,
            })
        });
        if let Some(text) = pasted
            && !text.trim().is_empty()
            && self.import_text(&text)
            && self.page != Page::Subscriptions
        {
            self.page = Page::Servers;
        }
    }

    fn sidebar(&mut self, ui: &mut Ui, p: &Palette) {
        if let Some(banner) = &self.banner {
            let width = ui.available_width();
            ui.add(egui::Image::new(banner).fit_to_exact_size(vec2(width, width * 640.0 / 1493.0)));
        } else {
            ui.horizontal(|ui| {
                if let Some(logo) = &self.logo {
                    ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(34.0, 34.0)));
                }
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.label(RichText::new("VC").font(strong(18.0)).color(p.text));
                    ui.label(RichText::new("VPNClient").size(12.0).color(p.muted));
                });
            });
        }
        ui.add_space(22.0);
        ui.spacing_mut().item_spacing.y = 4.0;
        let items = [
            (Page::Home, Icon::Power, "Подключение"),
            (Page::Servers, Icon::Servers, "Серверы"),
            (Page::Subscriptions, Icon::Subscriptions, "Подписки"),
            (Page::Logs, Icon::Logs, "Журнал"),
            (Page::Settings, Icon::Settings, "Настройки"),
        ];
        for (page, icon, label) in items {
            if widgets::nav_item(ui, p, self.page == page, icon, label).clicked() {
                self.page = page;
            }
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            let (color, title) = match &self.conn {
                Conn::Connected(_) => (p.accent, "Подключено"),
                Conn::Connecting { .. } => (p.warn, "Подключение…"),
                Conn::Idle => (p.muted, "Отключено"),
            };
            if let Conn::Connected(s) = &self.conn {
                ui.add(egui::Label::new(RichText::new(&s.server_name).size(12.0).color(p.muted)).truncate());
            }
            ui.horizontal(|ui| {
                widgets::status_dot(ui, color);
                ui.label(RichText::new(title).color(p.text).size(13.0));
            });
        });
    }

    // ---------------- Подключение ----------------

    fn page_home(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::page_header(ui, p, "Подключение", "Включение VPN, режим работы и IP-адреса");
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            self.home_banners(ui, p);
            ui.add_space(4.0);
            let avail = ui.available_width();
            if avail >= 640.0 {
                let gap = 18.0;
                let left_w = (avail * 0.40).clamp(260.0, 330.0);
                let right_w = avail - left_w - gap;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.allocate_ui_with_layout(vec2(left_w, 0.0), Layout::top_down(Align::Center), |ui| {
                        ui.set_width(left_w);
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.add_space(8.0);
                        self.home_power(ui, p);
                    });
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(vec2(right_w, 0.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(right_w);
                        ui.spacing_mut().item_spacing.x = 8.0;
                        self.home_network(ui, p);
                    });
                });
            } else {
                ui.vertical_centered(|ui| self.home_power(ui, p));
                ui.add_space(14.0);
                self.home_network(ui, p);
            }
            ui.add_space(16.0);
            self.home_server(ui, p);
        });
    }

    fn home_banners(&mut self, ui: &mut Ui, p: &Palette) {
        if let Some(err) = self.last_error.clone()
            && widgets::banner(ui, p.danger_soft, p.danger, &err)
        {
            self.last_error = None;
        }
        let notice = |ui: &mut Ui, edge: Color32, add: &mut dyn FnMut(&mut Ui)| {
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0, edge.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| add(ui));
                });
            ui.add_space(8.0);
        };
        let mut restart = false;
        let mut open_page: Option<String> = None;
        let mut retry: Option<vc::self_update::Release> = None;
        match &self.app_update {
            AppUpdate::Ready(rel) => notice(ui, p.accent, &mut |ui| {
                ui.label(RichText::new(format!("Загружена версия VC {}. Она установится при перезапуске.", rel.version)).color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::primary_button(ui, p, "Перезапустить сейчас").clicked() {
                        restart = true;
                    }
                });
            }),
            AppUpdate::Available(rel, err) => notice(ui, p.warn, &mut |ui| {
                let text = match err {
                    Some(e) => format!("Доступна версия VC {}, но загрузить её не удалось: {e}", rel.version),
                    None => format!("Доступна версия VC {}.", rel.version),
                };
                ui.add(egui::Label::new(RichText::new(text).color(p.warn)).wrap_mode(egui::TextWrapMode::Truncate));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::small_button(ui, "Страница релиза").clicked() {
                        open_page = Some(rel.page_url.clone());
                    }
                    if cfg!(windows) && widgets::small_button(ui, "Повторить").clicked() {
                        retry = Some(rel.clone());
                    }
                });
            }),
            _ => {}
        }
        if restart {
            self.restart_to_update();
        }
        if let Some(url) = open_page {
            vc::platform::open_url(&url);
        }
        if let Some(rel) = retry {
            self.download_update(rel);
        }

        if let Some((kind, text)) = self.missing_core_notice() {
            notice(ui, p.warn, &mut |ui| {
                ui.label(RichText::new(text.as_str()).color(p.warn));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.core_install_button(ui, p, kind));
            });
        }
        if self.settings.mode == VpnMode::Tun && !self.is_admin {
            let mut elevate = false;
            notice(ui, p.warn, &mut |ui| {
                ui.label(RichText::new("Для режима «Весь трафик» нужны права администратора.").color(p.warn));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::small_button(ui, "Перезапустить от имени администратора").clicked() {
                        elevate = true;
                    }
                });
            });
            if elevate {
                self.restart_as_admin();
            }
        }
    }

    fn home_power(&mut self, ui: &mut Ui, p: &Palette) {
        let state = match self.conn {
            Conn::Idle => PowerState::Off,
            Conn::Connecting { .. } => PowerState::Busy,
            Conn::Connected(_) => PowerState::On,
        };
        let hint = match state {
            PowerState::Off => "Включить VPN",
            PowerState::Busy => "Отменить подключение",
            PowerState::On => "Выключить VPN",
        };
        if widgets::power_button(ui, p, state, 128.0).on_hover_text(hint).clicked() {
            self.toggle_connection();
        }
        ui.add_space(10.0);
        let (title, color) = match state {
            PowerState::Off => ("Отключено", p.muted),
            PowerState::Busy => ("Подключение…", p.warn),
            PowerState::On => ("Подключено", p.accent),
        };
        ui.label(RichText::new(title).font(strong(20.0)).color(color));
        match &self.conn {
            Conn::Connected(s) => {
                ui.label(RichText::new(format!("Время сеанса {}", widgets::uptime(s.uptime_secs()))).color(p.muted).monospace());
            }
            _ => {
                ui.label(RichText::new(if state == PowerState::Busy { "Запуск ядра" } else { "Нажмите кнопку, чтобы подключиться" }).color(p.muted));
            }
        }
        ui.add_space(14.0);
        let mut mode = self.settings.mode;
        let busy = self.is_busy();
        if widgets::centered_row(ui, "mode", |ui| widgets::segmented(ui, p, &mut mode, &[(VpnMode::Proxy, "Прокси"), (VpnMode::Tun, "Весь трафик")], !busy)) {
            self.settings.mode = mode;
            self.save_settings_if_changed();
            if mode == VpnMode::Tun && !self.is_admin && self.is_connected() {
                self.disconnect();
                self.last_error = Some("Режим «Весь трафик» требует прав администратора. Подключение остановлено.".into());
            } else {
                self.reconnect_if_connected();
            }
        }
        ui.add_space(6.0);
        let desc = match self.settings.mode {
            VpnMode::Proxy => "Через VPN идут программы, использующие системный прокси Windows (браузеры и большинство приложений).",
            VpnMode::Tun => "Весь трафик компьютера идёт через виртуальный адаптер VC-VPN-TUN. Нужны права администратора.",
        };
        ui.add(egui::Label::new(RichText::new(desc).color(p.muted).size(12.5)).wrap().halign(Align::Center));
    }

    fn home_network(&mut self, ui: &mut Ui, p: &Palette) {
        let mut refresh = false;
        let mut copy: Option<String> = None;
        widgets::card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("IP-адреса").font(strong(15.0)).color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.settings.show_ip_info {
                        return;
                    }
                    if self.ip.vpn_loading || self.ip.direct_loading {
                        ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    } else if widgets::small_button(ui, "Обновить").on_hover_text("Определить IP-адреса заново").clicked() {
                        refresh = true;
                    }
                });
            });
            ui.add_space(8.0);

            let connected = self.is_connected();
            let ok = |r: &Option<Result<vc::geoip::IpInfo, String>>| r.as_ref().and_then(|r| r.as_ref().ok()).cloned();
            let direct = ok(&self.ip.direct);
            let vpn = if connected { ok(&self.ip.vpn) } else { None };
            let mut markers = Vec::new();
            if let Some((lat, lon)) = direct.as_ref().and_then(|d| d.coords) {
                markers.push(netmap::Marker { lat, lon, label: "Вы".into(), primary: false });
            }
            if let Some(v) = &vpn
                && let Some((lat, lon)) = v.coords
            {
                let label = if v.country.is_empty() { "VPN".to_string() } else { format!("VPN · {}", v.country) };
                markers.push(netmap::Marker { lat, lon, label, primary: true });
            }
            let w = ui.available_width();
            netmap::show(ui, p, w, &markers, &self.world_map);
            ui.add_space(10.0);

            if !self.settings.show_ip_info {
                ui.label(RichText::new("Определение IP-адреса выключено в настройках.").color(p.muted).size(12.5));
                return;
            }
            let value_w = (w - 150.0).max(80.0);
            egui::Grid::new("vc-net-grid").num_columns(2).spacing([14.0, 2.0]).show(ui, |ui| {
                let key = |ui: &mut Ui, t: &str| {
                    ui.label(RichText::new(t).color(p.muted).size(12.5));
                };
                let val = |ui: &mut Ui, t: &str, color: Color32| {
                    ui.scope(|ui| {
                        ui.set_max_width(value_w);
                        ui.add(egui::Label::new(RichText::new(t).color(color).size(12.5)).truncate());
                    });
                };
                let ip_row = |ui: &mut Ui, state: &Option<Result<vc::geoip::IpInfo, String>>, loading: bool, copy: &mut Option<String>| match state {
                    Some(Ok(i)) => {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(i.ip.to_string()).monospace().color(p.text));
                            if ui.add(egui::Button::new(RichText::new("Копировать").size(11.5)).small()).clicked() {
                                *copy = Some(i.ip.to_string());
                            }
                        });
                    }
                    Some(Err(e)) if !loading => {
                        ui.label(RichText::new("не удалось определить").color(p.danger).size(12.5)).on_hover_text(e.as_str());
                    }
                    _ => {
                        ui.label(RichText::new("определяется…").color(p.muted).size(12.5));
                    }
                };
                if connected {
                    key(ui, "IP через VPN");
                    ip_row(ui, &self.ip.vpn, self.ip.vpn_loading, &mut copy);
                    ui.end_row();
                    if let Some(v) = &vpn {
                        key(ui, "Выход VPN");
                        val(ui, &v.place(), p.text);
                        ui.end_row();
                        if !v.isp.is_empty() {
                            key(ui, "Провайдер");
                            val(ui, &v.isp, p.text);
                            ui.end_row();
                        }
                    }
                    if let Conn::Connected(s) = &self.conn {
                        key(ui, "Ядро");
                        let ver = if s.external_engine {
                            String::new()
                        } else {
                            self.core(s.core).version.clone().map(|v| format!(" {v}")).unwrap_or_default()
                        };
                        val(ui, &format!("{}{ver}", s.engine_label), p.text);
                        ui.end_row();
                        key(ui, "Подключение");
                        let t = match s.mode {
                            VpnMode::Proxy => format!(
                                "SOCKS5 :{} · HTTP :{}{}",
                                s.socks_port,
                                s.http_port,
                                if s.proxy_applied { " · системный прокси" } else { "" }
                            ),
                            VpnMode::Tun => format!("адаптер {} · весь трафик", vc::xray_config::TUN_NAME),
                        };
                        val(ui, &t, p.text);
                        ui.end_row();
                    }
                    key(ui, "IP без VPN");
                    match &direct {
                        Some(d) => val(ui, &format!("{} · {}", d.ip, d.place()), p.muted),
                        None => val(ui, "—", p.muted),
                    }
                    ui.end_row();
                } else {
                    key(ui, "Ваш IP");
                    ip_row(ui, &self.ip.direct, self.ip.direct_loading, &mut copy);
                    ui.end_row();
                    if let Some(d) = &direct {
                        key(ui, "Местоположение");
                        val(ui, &d.place(), p.text);
                        ui.end_row();
                        if !d.isp.is_empty() {
                            key(ui, "Провайдер");
                            val(ui, &d.isp, p.text);
                            ui.end_row();
                        }
                    }
                }
            });
            if !connected {
                ui.add_space(4.0);
                ui.label(RichText::new("После подключения на карте появится точка выхода VPN и её IP-адрес.").color(p.muted).size(12.0));
            }
        });
        if refresh {
            self.refresh_ip();
        }
        let traffic = self.traffic.totals();
        let traffic_active = self.traffic.is_active();
        let connected = self.is_connected();
        widgets::card(ui, p, |ui| {
            ui.label(RichText::new("Сетевой трафик").font(strong(15.0)).color(p.text));
            ui.add_space(4.0);
            ui.columns(2, |columns| {
                columns[0].vertical(|ui| {
                    ui.label(RichText::new("Входящий").size(12.0).color(p.muted));
                    ui.label(RichText::new(vc::traffic::format_bytes(traffic.received_bytes)).font(strong(17.0)).color(p.text));
                });
                columns[1].vertical(|ui| {
                    ui.label(RichText::new("Исходящий").size(12.0).color(p.muted));
                    ui.label(RichText::new(vc::traffic::format_bytes(traffic.sent_bytes)).font(strong(17.0)).color(p.text));
                });
            });
            let note = if traffic_active {
                "Сумма по активным Ethernet/Wi-Fi адаптерам с момента подключения."
            } else if connected {
                "Счётчики сетевых адаптеров недоступны."
            } else {
                "Измерение начнётся после подключения VPN."
            };
            ui.label(RichText::new(note).size(11.5).color(p.muted));
        });
        if let Some(ip) = copy {
            self.copy_to_clipboard(&ip, "IP-адрес");
        }
    }

    fn home_server(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::section_label(ui, p, "Сервер");
        ui.add_space(2.0);
        let selected = self.profiles.selected_server().cloned();
        let mut go_servers = false;
        widgets::card(ui, p, |ui| {
            ui.horizontal(|ui| {
                match &selected {
                    Some(s) => {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.add(egui::Label::new(RichText::new(&s.name).font(strong(16.0)).color(p.text)).truncate());
                            ui.label(RichText::new(format!("{} · {}", s.summary(), s.endpoint())).color(p.muted).size(12.5));
                        });
                    }
                    None => {
                        ui.label(RichText::new("Сервер не выбран").color(p.muted));
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::small_button(ui, if selected.is_some() { "Сменить" } else { "Выбрать" }).clicked() {
                        go_servers = true;
                    }
                    if let Some(s) = &selected {
                        ping_label(ui, p, self.pings.get(&s.id));
                    }
                });
            });
        });
        if go_servers {
            self.page = Page::Servers;
        }
    }

    // ---------------- Серверы ----------------

    fn page_servers(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::page_header(ui, p, "Серверы", "Ссылки vless, vmess, trojan, ss, hysteria2, tuic, wireguard и др. Ctrl+V вставляет из буфера.");
        ui.horizontal(|ui| {
            if widgets::primary_button(ui, p, "Вставить из буфера").clicked() {
                self.paste_from_clipboard();
            }
            if ui.button("Добавить вручную").clicked() {
                self.dialog = Dialog::AddServers { text: String::new() };
            }
            if ui.add_enabled(!self.profiles.servers.is_empty() && !self.pinging(), egui::Button::new("Пинг всех")).clicked() {
                self.ping_all();
            }
            if ui.add_enabled(!self.profiles.servers.is_empty() && !self.pinging() && !self.auto_select_pending, egui::Button::new("Автовыбор"))
                .on_hover_text("Проверить серверы и выбрать ответивший сервер с наименьшей задержкой")
                .clicked()
            {
                self.auto_select_best();
            }
            ui.checkbox(&mut self.sort_by_ping, "Сортировать по пингу");
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.server_filter).hint_text("Поиск по имени или адресу").desired_width(260.0));
            let current = match &self.source_filter {
                None => "Все источники".to_string(),
                Some(None) => "Добавленные вручную".to_string(),
                Some(Some(id)) => self.profiles.subscriptions.iter().find(|s| &s.id == id).map(|s| s.name.clone()).unwrap_or_else(|| "Все источники".into()),
            };
            egui::ComboBox::from_id_salt("vc-source").selected_text(current).width(220.0).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.source_filter, None, "Все источники");
                ui.selectable_value(&mut self.source_filter, Some(None), "Добавленные вручную");
                for s in &self.profiles.subscriptions {
                    ui.selectable_value(&mut self.source_filter, Some(Some(s.id.clone())), s.name.clone());
                }
            });
        });
        // Сброс фильтра по удалённой подписке.
        if let Some(Some(id)) = &self.source_filter
            && !self.profiles.subscriptions.iter().any(|s| &s.id == id)
        {
            self.source_filter = None;
        }
        ui.add_space(8.0);

        let q = self.server_filter.trim().to_lowercase();
        let mut rows: Vec<usize> = self
            .profiles
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| match &self.source_filter {
                None => true,
                Some(f) => &s.subscription_id == f,
            })
            .filter(|(_, server)| {
                q.is_empty() || self.server_search_index.get(&server.id)
                    .is_some_and(|(name, address)| name.contains(&q) || address.contains(&q))
            })
            .map(|(i, _)| i)
            .collect();
        if self.sort_by_ping {
            let key = |i: &usize| match self.pings.get(&self.profiles.servers[*i].id) {
                Some(PingState::Ok(ms)) => *ms as u64,
                Some(PingState::Pending) => u64::MAX - 1,
                _ => u64::MAX,
            };
            rows.sort_by_key(key);
        }

        if self.profiles.servers.is_empty() {
            empty_state(ui, p, "Серверов пока нет", "Скопируйте ссылку на сервер и нажмите «Вставить из буфера» или Ctrl+V. Подписки добавляются на странице «Подписки».");
            return;
        }
        if rows.is_empty() {
            empty_state(ui, p, "Ничего не найдено", "Измените условия поиска или источник.");
            return;
        }
        ui.label(RichText::new(format!("Показано {} из {}", rows.len(), self.profiles.servers.len())).size(12.0).color(p.muted));

        let mut actions = Vec::new();
        let mut country_lookups = Vec::new();
        let row_h = 58.0;
        let active_id = match &self.conn {
            Conn::Connected(s) => Some(s.server_id.clone()),
            _ => None,
        };
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h + 6.0, rows.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for &i in &rows[range] {
                let s = &self.profiles.servers[i];
                let selected = self.profiles.selected.as_deref() == Some(s.id.as_str());
                let active = active_id.as_deref() == Some(s.id.as_str());
                let source = match &s.subscription_id {
                    Some(id) => self.profiles.subscriptions.iter().find(|x| &x.id == id).map(|x| x.name.as_str()).unwrap_or("подписка"),
                    None => "вручную",
                };
                country_lookups.push(s.id.clone());
                server_row(
                    ui, p, s, selected, active, source,
                    self.pings.get(&s.id),
                    self.server_countries.get(&s.id),
                    self.server_flags.get(&s.id),
                    row_h,
                    &mut actions,
                );
            }
        });
        for id in country_lookups {
            self.request_server_country(&id);
        }
        self.apply_actions(actions);
    }

    fn apply_actions(&mut self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Select(id) => self.select_server(&id),
                Action::SelectAndConnect(id) => {
                    self.select_server(&id);
                    if matches!(self.conn, Conn::Idle) {
                        self.connect();
                    }
                    self.page = Page::Home;
                }
                Action::Ping(id) => self.ping_servers(vec![id]),
                Action::Edit(id) => {
                    if let Some(s) = self.profiles.server(&id) {
                        self.dialog = Dialog::EditServer { id, name: s.name.clone(), link: s.share_link.clone(), error: None };
                    }
                }
                Action::AskDeleteServer(id) => self.dialog = Dialog::ConfirmDeleteServer(id),
                Action::CopyLink(id) => {
                    if let Some(link) = self.profiles.server(&id).map(|s| s.share_link.clone()) {
                        self.copy_to_clipboard(&link, "Ссылка");
                    }
                }
                Action::UpdateSub(id) => self.update_subscription(&id),
                Action::ViewSubscription(id) => self.dialog = Dialog::SubscriptionDetails(id),
                Action::AskDeleteSub(id) => self.dialog = Dialog::ConfirmDeleteSubscription(id),
                Action::CopySubUrl(id) => {
                    if let Some(url) = self.profiles.subscriptions.iter().find(|s| s.id == id).map(|s| s.url.clone()) {
                        self.copy_to_clipboard(&url, "Адрес подписки");
                    }
                }
            }
        }
    }

    // ---------------- Подписки ----------------

    fn page_subscriptions(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::page_header(ui, p, "Подписки", "Адрес подписки от провайдера. Серверы из неё обновляются по кнопке.");
        let mut submit = false;
        let mut import_file = false;
        let mut open_qr = false;
        widgets::card(ui, p, |ui| {
            widgets::section_label(ui, p, "Новая подписка");
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_sub_name).hint_text("Название (необязательно)").desired_width(180.0));
                let url_w = (ui.available_width() - 200.0).max(160.0);
                let r = ui.add(egui::TextEdit::singleline(&mut self.new_sub_url).hint_text("https://…").desired_width(url_w));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
                if ui.button("Вставить").on_hover_text("Вставить адрес из буфера обмена").clicked()
                    && let Some(t) = VcApp::clipboard_text()
                {
                    self.new_sub_url = t.trim().chars().take(4096).collect();
                }
                if widgets::primary_button(ui, p, "Добавить").clicked() {
                    submit = true;
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if widgets::small_button(ui, "Загрузить файл")
                    .on_hover_text("Импортировать WireGuard .conf или текстовый список ссылок")
                    .clicked()
                {
                    import_file = true;
                }
                if widgets::small_button(ui, "QR-код")
                    .on_hover_text("Открыть сканер QR-кодов: камера или изображение")
                    .clicked()
                {
                    open_qr = true;
                }
            });
            if let Some(e) = &self.new_sub_error {
                ui.label(RichText::new(e).color(p.danger).size(12.5));
            }
        });
        if import_file {
            self.import_subscription_file();
        }
        if open_qr {
            self.open_qr_import();
        }
        if submit {
            let (name, url) = (std::mem::take(&mut self.new_sub_name), self.new_sub_url.trim().to_string());
            match self.add_subscription(name.clone(), url) {
                Ok(()) => {
                    self.new_sub_url.clear();
                    self.new_sub_error = None;
                }
                Err(e) => {
                    self.new_sub_name = name;
                    self.new_sub_error = Some(e);
                }
            }
        }
        ui.add_space(10.0);
        if self.profiles.subscriptions.is_empty() {
            empty_state(ui, p, "Подписок нет", "Вставьте адрес подписки выше. Поддерживаются списки ссылок, в том числе в формате base64.");
            return;
        }
        ui.horizontal(|ui| {
            widgets::section_label(ui, p, &format!("Подписки · {}", self.profiles.subscriptions.len()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::small_button(ui, "Обновить все").clicked() {
                    self.update_all_subscriptions();
                }
            });
        });
        let mut server_counts = std::collections::HashMap::<&str, usize>::new();
        for server in &self.profiles.servers {
            if let Some(subscription_id) = server.subscription_id.as_deref() {
                *server_counts.entry(subscription_id).or_default() += 1;
            }
        }
        let mut actions = Vec::new();
        const SUBSCRIPTION_ROW_HEIGHT: f32 = 146.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(
            ui,
            SUBSCRIPTION_ROW_HEIGHT + 6.0,
            self.profiles.subscriptions.len(),
            |ui, range| {
                ui.spacing_mut().item_spacing.y = 6.0;
                for index in range {
                    let sub = &self.profiles.subscriptions[index];
                    let count = server_counts.get(sub.id.as_str()).copied().unwrap_or_default();
                    let updating = self.updating_subs.contains(&sub.id);
                    widgets::card(ui, p, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 3.0;
                                ui.add(egui::Label::new(RichText::new(&sub.name).font(strong(15.0)).color(p.text)).truncate());
                                ui.add(egui::Label::new(RichText::new(widgets::mask_url(&sub.url)).color(p.muted).size(12.5).monospace()).truncate());
                                if let Some(description) = sub.description.as_deref().filter(|value| !value.trim().is_empty()) {
                                    ui.add(egui::Label::new(RichText::new(description).color(p.muted).size(12.0)).truncate());
                                }
                                let mut info = vec![format!("серверов: {count}")];
                                match sub.updated_at {
                                    Some(timestamp) => info.push(format!("обновлено {}", widgets::ago(timestamp))),
                                    None => info.push("ещё не обновлялась".into()),
                                }
                                let mut progress = None;
                                if let Some(user_info) = &sub.user_info {
                                    let used = user_info.upload.unwrap_or(0).saturating_add(user_info.download.unwrap_or(0));
                                    match user_info.total {
                                        Some(total) if total > 0 => {
                                            info.push(format!("трафик {} из {}", widgets::human_bytes(used), widgets::human_bytes(total)));
                                            progress = Some((used as f64 / total as f64).clamp(0.0, 1.0) as f32);
                                        }
                                        _ if used > 0 => info.push(format!("трафик {}", widgets::human_bytes(used))),
                                        _ => {}
                                    }
                                    if let Some(expire) = user_info.expire.filter(|value| *value > 0) {
                                        info.push(format!("до {}", widgets::date_from_unix(expire)));
                                    }
                                }
                                ui.add(egui::Label::new(RichText::new(info.join(" · ")).color(p.muted).size(12.0)).truncate());
                                if let Some(fraction) = progress {
                                    ui.add(egui::ProgressBar::new(fraction).desired_width(260.0).text(format!("{:.0}%", fraction * 100.0)));
                                }
                                if let Some(error) = &sub.last_error {
                                    ui.add(egui::Label::new(RichText::new(format!("Ошибка: {error}")).color(p.danger).size(12.0)).truncate());
                                } else if !sub.parse_errors.is_empty() {
                                    ui.label(RichText::new(format!("Пропущено записей: {}", sub.parse_errors.len())).color(p.muted).size(12.0));
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                if widgets::small_button(ui, "Подробнее").clicked() {
                                    actions.push(Action::ViewSubscription(sub.id.clone()));
                                }
                                if widgets::small_button(ui, "Удалить").clicked() {
                                    actions.push(Action::AskDeleteSub(sub.id.clone()));
                                }
                                if widgets::small_button(ui, "Копировать адрес").clicked() {
                                    actions.push(Action::CopySubUrl(sub.id.clone()));
                                }
                                if updating {
                                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                                } else if widgets::small_button(ui, "Обновить").clicked() {
                                    actions.push(Action::UpdateSub(sub.id.clone()));
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
            },
        );
        self.apply_actions(actions);
    }

    // ---------------- Журнал ----------------

    fn page_logs(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::page_header(ui, p, "Журнал", &format!("Файлы журнала: {}", self.paths.logs_dir().display()));
        ui.horizontal(|ui| {
            let mut kind = self.log_kind;
            if widgets::segmented(ui, p, &mut kind, &[(LogKind::App, "Приложение"), (LogKind::Xray, "Ядро")], true) {
                self.log_kind = kind;
            }
            ui.add_space(8.0);
            if ui.button("Обновить").clicked() {
                self.log_loaded_for = None;
            }
            if ui.button("Копировать").clicked() {
                let t = self.log_text.clone();
                self.copy_to_clipboard(&t, "Журнал");
            }
            if ui.button("Открыть папку").clicked() {
                vc::platform::open_folder(&self.paths.logs_dir());
            }
        });
        if self.log_loaded_for != Some(self.log_kind) {
            self.load_log();
        }
        ui.add_space(8.0);
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                egui::ScrollArea::both().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                    let mut text = self.log_text.as_str();
                    ui.add(egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).frame(egui::Frame::NONE));
                });
            });
    }

    // ---------------- Настройки ----------------

    fn page_settings(&mut self, ui: &mut Ui, p: &Palette) {
        widgets::page_header(ui, p, "Настройки", "");
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            widgets::section_label(ui, p, "Поведение при закрытии");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Что делать при нажатии на крестик окна?").color(p.text));
                let mut behavior = self.settings.close_behavior;
                if widgets::segmented(
                    ui,
                    p,
                    &mut behavior,
                    &[(CloseBehavior::Exit, "Полностью закрывать"), (CloseBehavior::Tray, "Сворачивать в трей")],
                    true,
                ) {
                    self.settings.close_behavior = behavior;
                }
                ui.label(RichText::new("При сворачивании в трей VPN продолжает работать в фоне. Выход доступен из меню значка VC возле часов.").size(12.0).color(p.muted));
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Хранение данных");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Здесь хранятся настройки, серверы, подписки, журналы ошибок и ядра.").color(p.muted));
                ui.add_space(4.0);
                ui.label(RichText::new(self.paths.data_dir.display().to_string()).monospace().color(p.text));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(matches!(self.conn, Conn::Idle), egui::Button::new("Изменить папку…")).on_disabled_hover_text("Сначала отключите VPN").clicked() {
                        self.change_data_dir();
                    }
                    if ui.button("Открыть папку").clicked() {
                        vc::platform::open_folder(&self.paths.data_dir);
                    }
                });
                ui.label(RichText::new("Например, D:\\VC. Данные копируются в новую папку, старая остаётся без изменений.").size(12.0).color(p.muted));
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Ядро");
            widgets::card(ui, p, |ui| self.settings_cores(ui, p));
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Автообновление");
            widgets::card(ui, p, |ui| self.settings_auto_update(ui, p));
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Маршрутизация и подключение");
            widgets::card(ui, p, |ui| {
                if !matches!(self.conn, Conn::Idle) {
                    ui.label(RichText::new("Изменения применятся при следующем подключении.").size(12.5).color(p.warn));
                }
                egui::Grid::new("vc-conn-grid").num_columns(2).spacing([24.0, 10.0]).show(ui, |ui| {
                    ui.label("SOCKS5-порт");
                    ui.add(egui::DragValue::new(&mut self.settings.socks_port).range(1024..=65535));
                    ui.end_row();
                    ui.label("HTTP-порт");
                    ui.add(egui::DragValue::new(&mut self.settings.http_port).range(1024..=65535));
                    ui.end_row();
                    ui.label("Системный прокси");
                    ui.checkbox(&mut self.settings.set_system_proxy, "Включать в режиме «Прокси»");
                    ui.end_row();
                    ui.label("Маршруты LAN");
                    ui.checkbox(&mut self.settings.bypass_lan, "Не направлять локальную сеть через VPN");
                    ui.end_row();
                    ui.label("DNS для TUN");
                    ui.horizontal(|ui| {
                        let r = ui.add(egui::TextEdit::singleline(&mut self.tun_dns_edit).desired_width(140.0));
                        let valid = self.tun_dns_edit.trim().parse::<std::net::IpAddr>().is_ok();
                        if r.changed() && valid {
                            self.settings.tun_dns = self.tun_dns_edit.trim().to_string();
                        }
                        if !valid {
                            ui.label(RichText::new("Нужен IP-адрес").color(p.danger).size(12.5));
                        }
                    });
                    ui.end_row();
                    ui.end_row();
                    
                });
                if self.settings.socks_port == self.settings.http_port {
                    ui.label(RichText::new("SOCKS- и HTTP-порт должны различаться.").color(p.danger).size(12.5));
                }
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Исключения VPN");
            let mut add_domain = false;
            let mut remove_domain = None;
            let mut add_app = false;
            let mut remove_app = None;
            let domains = self.settings.bypass_domains.clone();
            let apps = self.settings.bypass_apps.clone();
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Сайты из списка будут открываться напрямую, не используя VPN. Можно указать домен или полный URL.").color(p.muted).size(12.5));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.bypass_domain_input).hint_text("example.com или https://example.com").desired_width(280.0));
                    if ui.add_enabled(
                        self.settings.bypass_domains.len() < vc::model::MAX_BYPASS_DOMAINS,
                        egui::Button::new("Добавить"),
                    ).clicked() {
                        add_domain = true;
                    }
                });
                for (index, domain) in domains.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(domain).monospace().color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Удалить").clicked() {
                                remove_domain = Some(index);
                            }
                        });
                    });
                }
                if domains.is_empty() {
                    ui.label(RichText::new("Нет исключённых сайтов.").size(12.0).color(p.muted));
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("Приложения исключаются из VPN в режиме «Весь трафик» (TUN). Укажите имя EXE или полный путь к файлу.").color(p.muted).size(12.5));
                if self.settings.mode == VpnMode::Proxy {
                    ui.label(RichText::new("Переключите режим на «Весь трафик», чтобы использовать исключения приложений.").color(p.warn).size(12.0));
                }
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.bypass_app_input).hint_text("chrome.exe или C:\\Apps\\browser.exe").desired_width(280.0));
                    if ui.add_enabled(
                        self.settings.bypass_apps.len() < vc::model::MAX_BYPASS_APPS,
                        egui::Button::new("Добавить"),
                    ).clicked() {
                        add_app = true;
                    }
                });
                for (index, app) in apps.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(app).monospace().color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Удалить").clicked() {
                                remove_app = Some(index);
                            }
                        });
                    });
                }
                if apps.is_empty() {
                    ui.label(RichText::new("Нет исключённых приложений.").size(12.0).color(p.muted));
                }
            });
            if add_domain {
                match vc::model::normalize_bypass_domain(&self.bypass_domain_input) {
                    Some(domain) if self.settings.bypass_domains.iter().any(|item| item == &domain) => {
                        self.toast("Этот сайт уже добавлен", ToastKind::Info);
                    }
                    Some(domain) => {
                        self.settings.bypass_domains.push(domain);
                        self.bypass_domain_input.clear();
                    }
                    None => self.toast("Введите корректный домен или URL", ToastKind::Error),
                }
            }
            if let Some(index) = remove_domain
                && index < self.settings.bypass_domains.len()
            {
                self.settings.bypass_domains.remove(index);
            }
            if add_app {
                match vc::model::normalize_bypass_app(&self.bypass_app_input) {
                    Some(app) if self.settings.bypass_apps.iter().any(|item| item.eq_ignore_ascii_case(&app)) => {
                        self.toast("Это приложение уже добавлено", ToastKind::Info);
                    }
                    Some(app) => {
                        self.settings.bypass_apps.push(app);
                        self.bypass_app_input.clear();
                    }
                    None => self.toast("Укажите имя EXE или полный путь к EXE", ToastKind::Error),
                }
            }
            if let Some(index) = remove_app
                && index < self.settings.bypass_apps.len()
            {
                self.settings.bypass_apps.remove(index);
            }
            ui.add_space(12.0);

            widgets::section_label(ui, p, "IP-адреса");
            widgets::card(ui, p, |ui| {
                if ui.checkbox(&mut self.settings.show_ip_info, "Определять IP-адрес и местоположение").changed() {
                    if self.settings.show_ip_info {
                        self.refresh_ip();
                    } else {
                        self.ip.direct = None;
                        self.ip.vpn = None;
                    }
                }
                ui.label(
                    RichText::new("Запрос отправляется в ipwho.is (резервные: ip.sb, ipinfo.io) при запуске, после подключения и по кнопке «Обновить». Местоположение примерное — по базе IP-адресов.")
                        .size(12.0)
                        .color(p.muted),
                );
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Процессы ядра");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Если VPN вылетел, а ядро (xray.exe, sing-box.exe или mihomo.exe) осталось работать и держит порты, его можно завершить здесь. Заодно возвращается системный прокси.").color(p.muted));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let enabled = !self.killing_cores && !self.is_busy();
                    if ui.add_enabled(enabled, egui::Button::new("Завершить процессы ядра")).on_hover_text("Только процессы из папок ядер VC. Если VPN включён, он будет отключён.").clicked() {
                        self.kill_cores(false, false);
                    }
                    if ui.add_enabled(enabled, egui::Button::new("Все процессы ядер…")).on_hover_text("Включая xray, sing-box и mihomo других программ").clicked() {
                        self.dialog = Dialog::ConfirmKillAllCores;
                    }
                    if self.killing_cores {
                        ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    }
                });
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Расширенные настройки (для опытных)");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Параметры диагностики и фоновых процессов.").color(p.muted).size(12.5));
                ui.add_space(8.0);
                ui.label("Проверка доступности серверов");
                let mut mode = self.settings.ping_mode;
                if widgets::segmented(ui, p, &mut mode, &[(PingMode::Tcp, "TCP-порт"), (PingMode::Real, "Через VPN")], true) {
                    self.settings.ping_mode = mode;
                    self.settings.ping_mode_manual = true;
                }
                let hint = match mode {
                    PingMode::Tcp => "Проверяется TCP-порт, а не работоспособность VPN.",
                    PingMode::Real => "Проверяется HTTP-ответ через временный VPN-туннель.",
                };
                ui.label(RichText::new(hint).size(12.0).color(p.muted));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Таймаут проверки");
                    ui.add(egui::Slider::new(&mut self.settings.ping_timeout_ms, 500..=10_000).suffix(" мс").step_by(100.0));
                });
                ui.horizontal(|ui| {
                    ui.label("Уровень журнала ядра");
                    egui::ComboBox::from_id_salt("vc-loglevel").selected_text(self.settings.xray_log_level.clone()).show_ui(ui, |ui| {
                        for level in LOG_LEVELS {
                            ui.selectable_value(&mut self.settings.xray_log_level, level.to_string(), level);
                        }
                    });
                });
                ui.add_space(6.0);
                ui.checkbox(&mut self.settings.kill_stale_xray, "Автоматически завершать оставшиеся ядра VC при запуске");
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Внешний вид");
            widgets::card(ui, p, |ui| {
                let mut t = self.settings.theme;
                if widgets::segmented(ui, p, &mut t, &[(Theme::Dark, "Тёмная"), (Theme::Light, "Светлая")], true) {
                    self.settings.theme = t;
                    theme::apply_with_background(
                        ui.ctx(), t, self.settings.accent_color, self.settings.custom_accent_color,
                        self.settings.use_custom_background.then_some(self.settings.custom_background),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Цвет акцента");
                    egui::ComboBox::from_id_salt("vc-accent-color")
                        .selected_text(match self.settings.accent_color {
                            vc::model::AccentColor::Mint => "Мятный",
                            vc::model::AccentColor::Blue => "Синий",
                            vc::model::AccentColor::Amber => "Янтарный",
                            vc::model::AccentColor::Coral => "Коралловый",
                            vc::model::AccentColor::Custom => "Свой цвет",
                        })
                        .show_ui(ui, |ui| {
                            for (value, label) in [
                                (vc::model::AccentColor::Mint, "Мятный"),
                                (vc::model::AccentColor::Blue, "Синий"),
                                (vc::model::AccentColor::Amber, "Янтарный"),
                                (vc::model::AccentColor::Coral, "Коралловый"),
                                (vc::model::AccentColor::Custom, "Свой цвет"),
                            ] {
                                if ui.selectable_value(&mut self.settings.accent_color, value, label).changed() {
                                    theme::apply_with_background(
                                            ui.ctx(), self.settings.theme, value, self.settings.custom_accent_color,
                                            self.settings.use_custom_background.then_some(self.settings.custom_background),
                                        );
                                }
                            }
                        });
                });
                if self.settings.accent_color == vc::model::AccentColor::Custom {
                    ui.horizontal(|ui| {
                        ui.label("Свой цвет");
                        if ui.color_edit_button_srgb(&mut self.settings.custom_accent_color).changed() {
                            theme::apply_with_background(
                                ui.ctx(), self.settings.theme, self.settings.accent_color, self.settings.custom_accent_color,
                                self.settings.use_custom_background.then_some(self.settings.custom_background),
                            );
                        }
                        ui.label(RichText::new(format!(
                            "#{:02X}{:02X}{:02X}",
                            self.settings.custom_accent_color[0],
                            self.settings.custom_accent_color[1],
                            self.settings.custom_accent_color[2]
                        )).color(p.muted).monospace());
                    });
                }
                ui.add_space(8.0);
                if ui.checkbox(&mut self.settings.use_custom_background, "Свой цвет фона").changed() {
                    theme::apply_with_background(
                        ui.ctx(), self.settings.theme, self.settings.accent_color, self.settings.custom_accent_color,
                        self.settings.use_custom_background.then_some(self.settings.custom_background),
                    );
                }
                if self.settings.use_custom_background {
                    ui.horizontal(|ui| {
                        ui.label("Цвет фона");
                        if ui.color_edit_button_srgb(&mut self.settings.custom_background).changed() {
                            theme::apply_with_background(
                                ui.ctx(), self.settings.theme, self.settings.accent_color, self.settings.custom_accent_color,
                                Some(self.settings.custom_background),
                            );
                        }
                        ui.label(RichText::new(format!(
                            "#{:02X}{:02X}{:02X}",
                            self.settings.custom_background[0],
                            self.settings.custom_background[1],
                            self.settings.custom_background[2]
                        )).color(p.muted).monospace());
                    });
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Масштаб интерфейса");
                    if ui.add(egui::Slider::new(&mut self.settings.ui_scale_percent, 85..=125).suffix("%")).changed() {
                        ui.ctx().set_zoom_factor(f32::from(self.settings.ui_scale_percent) / 100.0);
                    }
                });
                if ui.checkbox(&mut self.settings.custom_window_frame, "Использовать собственную рамку окна").changed() {
                    self.frame_applied = None;
                }
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Веб-панель");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Управляйте подключением и выбирайте серверы через браузер на этом компьютере. Панель доступна только через localhost.").color(p.muted).size(12.5));
                ui.add_space(6.0);
                if self.web_server.is_none() {
                    ui.label(RichText::new("Локальный сервер панели не запущен. Подробности — в журнале приложения.").color(p.danger).size(12.5));
                } else {
                    let changed = ui.checkbox(&mut self.settings.web_enabled, "Разрешить управление через браузер").changed();
                    if changed {
                        if let Some(server) = &self.web_server {
                            server.set_enabled(self.settings.web_enabled);
                        }
                        self.save_settings_if_changed();
                        self.toast(
                            if self.settings.web_enabled { "Веб-панель включена" } else { "Веб-панель выключена" },
                            ToastKind::Info,
                        );
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(if self.web_server.as_ref().is_some_and(|server| server.is_enabled()) { "Состояние: включена" } else { "Состояние: выключена" }).color(p.muted).size(12.5));
                        if self.settings.web_enabled
                            && ui.button("Открыть в браузере").clicked()
                            && let Some(server) = &self.web_server
                        {
                            vc::platform::open_local_url(&server.url());
                        }
                    });
                    ui.label(RichText::new("Команды терминала: vclient web — включить и открыть; vclient web off — выключить.").color(p.muted).size(12.0).monospace());
                }
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "О программе");
            widgets::card(ui, p, |ui| {
                ui.horizontal(|ui| {
                    if let Some(logo) = &self.logo {
                        ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(44.0, 44.0)));
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new(format!("VC — VPNClient {}", env!("CARGO_PKG_VERSION"))).font(strong(15.0)));
                        ui.label(RichText::new("Клиент для Windows на Rust. Подключение выполняют ядра Xray-core, sing-box или mihomo.").color(p.muted).size(12.5));
                        ui.label(RichText::new(if self.is_admin { "Запущено с правами администратора" } else { "Запущено без прав администратора" }).color(p.muted).size(12.5));
                    });
                });
            });
            ui.add_space(12.0);

            widgets::section_label(ui, p, "Информация");
            widgets::card(ui, p, |ui| {
                ui.label(RichText::new("Политика конфиденциальности").font(strong(14.0)).color(p.text));
                ui.add_space(4.0);
                ui.label(RichText::new("Настройки, серверы, адреса подписок и журналы сохраняются локально в выбранной папке VC. Приложение не запрашивает ФИО, номер телефона или адрес электронной почты.").color(p.muted).size(12.5));
                ui.add_space(4.0);
                ui.label(RichText::new("При обновлении подписки VC обращается к URL, который вы добавили. При проверке обновлений приложения и загрузке ядер используются GitHub Releases.").color(p.muted).size(12.5));
                ui.add_space(4.0);
                ui.label(RichText::new("При включённом определении IP запрос отправляется в ipwho.is, а при недоступности — в ip.sb или ipinfo.io. Эти сервисы получают IP-адрес вашего подключения.").color(p.muted).size(12.5));
                ui.add_space(4.0);
                ui.label(RichText::new("Проверка реальной задержки отправляет запрос к cp.cloudflare.com через выбранный VPN-сервер.").color(p.muted).size(12.5));
                ui.add_space(4.0);
                ui.label(RichText::new("Не передавайте журналы и файлы конфигурации третьим лицам без проверки: в них могут содержаться адреса серверов и технические сведения о подключении.").color(p.muted).size(12.5));
            });
            ui.add_space(8.0);
        });
    }

    fn settings_auto_update(&mut self, ui: &mut Ui, p: &Palette) {
        ui.checkbox(&mut self.settings.auto_update_subs, "Обновлять подписки и их серверы автоматически");
        ui.add_enabled_ui(self.settings.auto_update_subs, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(26.0);
                ui.label(RichText::new("Каждые").color(p.muted));
                ui.add(egui::Slider::new(&mut self.settings.sub_update_hours, 1..=vc::model::SUB_UPDATE_MAX_HOURS).suffix(" ч").logarithmic(true));
            });
        });
        ui.checkbox(&mut self.settings.auto_ping, "Проверять пинг серверов при запуске и после обновления подписок");
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);
        ui.checkbox(&mut self.settings.auto_update_app, "Проверять и загружать новые версии VC (раз в сутки)");
        ui.add_space(4.0);
        let mut check = false;
        let mut restart = false;
        let mut open_page: Option<String> = None;
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Установлена версия {}", vc::self_update::current_version())).color(p.text));
            ui.add_space(8.0);
            match &self.app_update {
                AppUpdate::Checking => {
                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    ui.label(RichText::new("Проверка…").color(p.muted));
                }
                AppUpdate::Downloading(rel, pr) => {
                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    let done = pr.downloaded.load(std::sync::atomic::Ordering::Relaxed);
                    let t = match pr.fraction() {
                        Some(f) => format!("Загрузка {} — {:.0}%", rel.version, f * 100.0),
                        None => format!("Загрузка {} — {}", rel.version, widgets::human_bytes(done)),
                    };
                    ui.label(RichText::new(t).color(p.muted));
                }
                AppUpdate::Ready(rel) => {
                    ui.label(RichText::new(format!("Версия {} готова к установке", rel.version)).color(p.accent));
                    if widgets::primary_button(ui, p, "Перезапустить").clicked() {
                        restart = true;
                    }
                }
                AppUpdate::Available(rel, _) => {
                    ui.label(RichText::new(format!("Доступна версия {}", rel.version)).color(p.warn));
                    if ui.button("Страница релиза").clicked() {
                        open_page = Some(rel.page_url.clone());
                    }
                }
                state => {
                    if ui.button("Проверить обновления").clicked() {
                        check = true;
                    }
                    if matches!(state, AppUpdate::UpToDate) {
                        ui.label(RichText::new("Это последняя версия").color(p.muted));
                    }
                }
            }
        });
        if let AppUpdate::Failed(e) = &self.app_update {
            ui.add(egui::Label::new(RichText::new(e.as_str()).color(p.danger).size(12.5)).wrap());
        }
        if let Some(t) = self.settings.app_update_checked_at {
            ui.label(RichText::new(format!("Последняя проверка: {}", widgets::ago(t))).size(12.0).color(p.muted));
        }
        ui.label(RichText::new("Новая версия скачивается из GitHub Releases, проверяется по SHA-256 и ставится при перезапуске или выходе из VC.").size(12.0).color(p.muted));
        if check {
            self.check_app_update(true);
        }
        if restart {
            self.restart_to_update();
        }
        if let Some(url) = open_page {
            vc::platform::open_url(&url);
        }
    }

    /// Баннер на главной: для выбранного сервера не хватает ядра.
    fn missing_core_notice(&self) -> Option<(CoreKind, String)> {
        if let Some(kind) = self.need_core
            && self.core(kind).path.is_none()
        {
            return Some((kind, format!("Для этого сервера нужно ядро {}.", kind.label())));
        }
        match self.profiles.selected_server() {
            Some(server) => match vc::cores::choose(server, &self.settings, &|k| self.core(k).path.is_some()) {
                Choice::Need(kind) => Some((kind, format!("Для сервера «{}» нужно ядро {}.", short_name(&server.name), kind.label()))),
                _ => None,
            },
            None if self.cores.iter().all(|c| c.path.is_none()) => {
                Some((self.settings.core, format!("Ядро {} не установлено. Оно нужно для подключения.", self.settings.core.label())))
            }
            None => None,
        }
    }

    fn settings_cores(&mut self, ui: &mut Ui, p: &Palette) {
        ui.label(RichText::new("Предпочитаемый движок подключения").color(p.text));
        let mut profile = self.settings.engine_profile;
        egui::ComboBox::from_id_salt("vc-engine-profile")
            .selected_text(profile.label())
            .width(320.0)
            .show_ui(ui, |ui| {
                for option in EngineProfile::ALL {
                    ui.selectable_value(&mut profile, option, option.label());
                }
            });
        if profile != self.settings.engine_profile {
            self.settings.engine_profile = profile;
            if let Some(core) = profile.core() {
                self.settings.core = core;
            }
            if profile == EngineProfile::Automatic {
                self.settings.core_fallback = true;
            }
        }

        let hint = match profile {
            EngineProfile::Automatic => "VC подбирает совместимое ядро по протоколу. Основное предпочтение — Xray; можно переключить его ниже.",
            EngineProfile::Xray => "Xray Core — универсальное ядро для поддерживаемых TCP/REALITY/WS и WireGuard-подключений.",
            EngineProfile::SingBox => "sing-box обслуживает совместимые ссылки, а также ShadowTLS v3, SSH-туннели и Tor с мостами Snowflake/Meek.",
            EngineProfile::Mihomo => "Mihomo — универсальное ядро, включая ShadowsocksR и Mieru.",
            EngineProfile::AmneziaWg => "AmneziaWG запускается отдельной официальной Windows-службой для импортированных .conf; нужны TUN и права администратора.",
            EngineProfile::ShadowTls => "ShadowTLS v3 выполняется через sing-box. Этот профиль задаёт sing-box как предпочтительное ядро.",
            EngineProfile::Mieru => "Mieru выполняется через mihomo. Этот профиль задаёт mihomo как предпочтительное ядро.",
            EngineProfile::Ssh => "SSH-туннели выполняются через sing-box. Этот профиль задаёт sing-box как предпочтительное ядро.",
            EngineProfile::Tor => "Tor, Snowflake и Meek выполняются через sing-box и Tor Expert Bundle.",
        };
        ui.label(RichText::new(hint).size(12.0).color(p.muted));
        ui.add_space(6.0);
        ui.checkbox(&mut self.settings.core_fallback, "Автовыбор другого ядра, если выбранное не поддерживает сервер");
        ui.add_space(10.0);

        egui::Grid::new("vc-cores-grid").num_columns(3).spacing([18.0, 10.0]).show(ui, |ui| {
            for kind in CoreKind::ALL {
                ui.label(RichText::new(kind.label()).font(strong(13.5)).color(p.text));
                let info = self.core(kind);
                match (&info.path, &info.version) {
                    (Some(_), v) => {
                        ui.label(RichText::new(v.clone().map(|v| format!("версия {v}")).unwrap_or_else(|| "установлено".into())).color(p.muted))
                    }
                    (None, _) => ui.label(RichText::new("не установлено").color(p.muted)),
                }
                .on_hover_text(info.path.as_ref().map(|x| x.display().to_string()).unwrap_or_default());
                ui.horizontal(|ui| self.core_install_button(ui, p, kind));
                ui.end_row();
            }
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Базовые исполняемые файлы Xray, sing-box и mihomo скачиваются из официальных релизов GitHub с проверкой SHA-256. ShadowTLS, Mieru, SSH и Tor используют совместимое базовое ядро; AmneziaWG поставляется отдельной службой.")
                .size(12.0)
                .color(p.muted),
        );
    }

    fn core_install_button(&mut self, ui: &mut Ui, p: &Palette, kind: CoreKind) {
        if let Some(pr) = self.core(kind).progress.clone() {
            ui.add(egui::Spinner::new().size(16.0).color(p.accent));
            let done = pr.downloaded.load(std::sync::atomic::Ordering::Relaxed);
            let text = match pr.fraction() {
                Some(f) => format!("Загрузка {:.0}% ({})", f * 100.0, widgets::human_bytes(done)),
                None => format!("Загрузка… {}", widgets::human_bytes(done)),
            };
            ui.label(RichText::new(text).color(p.muted));
        } else {
            let installed = self.core(kind).path.is_some();
            let label = if installed { "Обновить".to_string() } else { format!("Скачать {}", kind.label()) };
            let in_use = matches!(&self.conn, Conn::Connected(s) if !s.external_engine && s.core == kind) || self.is_busy();
            let other_loading = self.cores.iter().any(|c| c.progress.is_some());
            if ui
                .add_enabled(!in_use && !other_loading, egui::Button::new(label))
                .on_disabled_hover_text(if in_use { "Ядро сейчас используется — отключите VPN" } else { "Идёт загрузка другого ядра" })
                .clicked()
            {
                self.install_core(kind);
            }
        }
    }

    // ---------------- Диалоги ----------------

    fn dialogs(&mut self, ctx: &egui::Context, p: &Palette) {
        let mut dialog = std::mem::replace(&mut self.dialog, Dialog::None);
        let mut keep = true;
        let frame = egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(10)).inner_margin(egui::Margin::same(20));
        match &mut dialog {
            Dialog::None => keep = false,
            Dialog::AddServers { text } => {
                let r = egui::Modal::new(egui::Id::unique("vc-add")).frame(frame).show(ctx, |ui| {
                    ui.set_width(520.0);
                    ui.label(RichText::new("Добавить серверы").font(strong(18.0)));
                    ui.label(RichText::new("Вставьте одну или несколько ссылок, по одной на строке. Адреса подписок (https://) тоже подойдут.").color(p.muted));
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(text).desired_rows(8).desired_width(f32::INFINITY).hint_text("vless://…").font(egui::TextStyle::Monospace));
                    });
                    ui.add_space(8.0);
                    let mut res = None;
                    ui.horizontal(|ui| {
                        if ui.button("Вставить из буфера").clicked()
                            && let Some(t) = VcApp::clipboard_text()
                        {
                            if !text.is_empty() && !text.ends_with('\n') {
                                text.push('\n');
                            }
                            text.push_str(&t);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::primary_button(ui, p, "Добавить").clicked() {
                                res = Some(true);
                            }
                            if ui.button("Отмена").clicked() {
                                res = Some(false);
                            }
                        });
                    });
                    res
                });
                match r.inner {
                    Some(true) => {
                        let t = text.clone();
                        if self.import_text(&t) {
                            keep = false;
                        }
                    }
                    Some(false) => keep = false,
                    None if r.should_close() => keep = false,
                    None => {}
                }
            }
            Dialog::EditServer { id, name, link, error } => {
                let r = egui::Modal::new(egui::Id::unique("vc-edit")).frame(frame).show(ctx, |ui| {
                    ui.set_width(520.0);
                    ui.label(RichText::new("Изменить сервер").font(strong(18.0)));
                    ui.add_space(6.0);
                    ui.label("Название");
                    ui.add(egui::TextEdit::singleline(name).desired_width(f32::INFINITY));
                    ui.label("Ссылка");
                    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(link).desired_rows(4).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                    });
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(p.danger));
                    }
                    ui.add_space(8.0);
                    let mut res = None;
                    ui.horizontal(|ui| {
                        if ui.button("Копировать ссылку").clicked() {
                            res = Some(2);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::primary_button(ui, p, "Сохранить").clicked() {
                                res = Some(1);
                            }
                            if ui.button("Отмена").clicked() {
                                res = Some(0);
                            }
                        });
                    });
                    res
                });
                match r.inner {
                    Some(1) => {
                        let (i, n, l) = (id.clone(), name.clone(), link.clone());
                        match self.update_server(&i, &n, &l) {
                            Ok(()) => {
                                keep = false;
                                self.toast("Сервер сохранён", ToastKind::Success);
                            }
                            Err(e) => *error = Some(e),
                        }
                    }
                    Some(2) => {
                        let l = link.clone();
                        self.copy_to_clipboard(&l, "Ссылка");
                    }
                    Some(_) => keep = false,
                    None if r.should_close() => keep = false,
                    None => {}
                }
            }
            Dialog::SubscriptionDetails(id) => {
                let sub = self.profiles.subscriptions.iter().find(|item| &item.id == id).cloned();
                if let Some(sub) = sub {
                    let count = self.profiles.servers.iter().filter(|server| server.subscription_id.as_deref() == Some(sub.id.as_str())).count();
                    let names: Vec<String> = self.profiles.servers.iter()
                        .filter(|server| server.subscription_id.as_deref() == Some(sub.id.as_str()))
                        .take(20)
                        .map(|server| server.name.clone())
                        .collect();
                    let omitted = count.saturating_sub(names.len());
                    let mut action = None;
                    let response = egui::Modal::new(egui::Id::unique(("vc-sub-details", id.as_str()))).frame(frame).show(ctx, |ui| {
                        ui.set_width(560.0);
                        ui.label(RichText::new(&sub.name).font(strong(19.0)).color(p.text));
                        ui.add_space(8.0);
                        ui.label(RichText::new("Адрес подписки").color(p.muted).size(12.0));
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(RichText::new(widgets::mask_url(&sub.url)).monospace().color(p.text)).truncate());
                            if widgets::small_button(ui, "Копировать").clicked() {
                                action = Some(true);
                            }
                        });

                        ui.add_space(8.0);
                        ui.label(RichText::new("Описание").color(p.muted).size(12.0));
                        match sub.description.as_deref().filter(|value| !value.trim().is_empty()) {
                            Some(description) => { ui.add(egui::Label::new(RichText::new(description).color(p.text)).wrap()); }
                            None => { ui.label(RichText::new("Провайдер не добавил описание подписки.").color(p.muted)); }
                        }

                        ui.add_space(10.0);
                        ui.label(RichText::new("Общая информация").font(strong(14.0)).color(p.text));
                        ui.label(format!("Серверов: {count}"));
                        match sub.updated_at {
                            Some(timestamp) => ui.label(format!("Последнее успешное обновление: {} · {}", widgets::date_from_unix(timestamp), widgets::ago(timestamp))),
                            None => ui.label("Подписка ещё не обновлялась"),
                        };
                        if let Some(timestamp) = sub.attempted_at {
                            ui.label(format!("Последняя попытка: {} · {}", widgets::date_from_unix(timestamp), widgets::ago(timestamp)));
                        }
                        if let Some(error) = &sub.last_error {
                            ui.add(egui::Label::new(RichText::new(format!("Ошибка обновления: {error}")).color(p.danger)).wrap());
                        }

                        ui.add_space(8.0);
                        ui.label(RichText::new("Использование трафика").font(strong(14.0)).color(p.text));
                        if let Some(info) = &sub.user_info {
                            if let Some(upload) = info.upload {
                                ui.label(format!("Отправлено: {}", widgets::human_bytes(upload)));
                            }
                            if let Some(download) = info.download {
                                ui.label(format!("Получено: {}", widgets::human_bytes(download)));
                            }
                            let used = info.upload.unwrap_or(0).saturating_add(info.download.unwrap_or(0));
                            if let Some(total) = info.total.filter(|value| *value > 0) {
                                let fraction = (used as f64 / total as f64).clamp(0.0, 1.0) as f32;
                                ui.add(egui::ProgressBar::new(fraction).desired_width(f32::INFINITY).text(
                                    format!("{:.0}% · {} / {}", fraction * 100.0, widgets::human_bytes(used), widgets::human_bytes(total))
                                ));
                            } else if info.upload.is_some() || info.download.is_some() {
                                ui.label(format!("Использовано: {}", widgets::human_bytes(used)));
                                ui.label("Общий лимит не передан провайдером.");
                            } else {
                                ui.label(RichText::new("Данные о расходе трафика не переданы.").color(p.muted));
                            }
                            if let Some(expire) = info.expire.filter(|value| *value > 0) {
                                let state = if expire <= vc::model::unix_now() { "срок действия истёк" } else { "действует" };
                                ui.label(format!("Срок действия: {} · {state}", widgets::date_from_unix(expire)));
                            } else {
                                ui.label("Срок действия не указан провайдером.");
                            }
                        } else {
                            ui.label(RichText::new("Провайдер не передал данные о трафике и сроке действия.").color(p.muted));
                        }

                        if !sub.parse_errors.is_empty() {
                            ui.add_space(8.0);
                            ui.collapsing(format!("Пропущенные записи · {}", sub.parse_errors.len()), |ui| {
                                for error in &sub.parse_errors {
                                    ui.add(egui::Label::new(RichText::new(error).color(p.muted).size(12.0)).wrap());
                                }
                            });
                        }
                        ui.collapsing(format!("Серверы подписки · {count}"), |ui| {
                            if names.is_empty() {
                                ui.label(RichText::new("Серверов пока нет.").color(p.muted));
                            } else {
                                for name in &names { ui.label(name); }
                                if omitted > 0 { ui.label(RichText::new(format!("И ещё {omitted}…")).color(p.muted)); }
                            }
                        });
                        ui.add_space(12.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::primary_button(ui, p, "Готово").clicked() {
                                action = Some(false);
                            }
                        });
                    });
                    match action {
                        Some(true) => self.copy_to_clipboard(&sub.url, "Адрес подписки"),
                        Some(false) => keep = false,
                        None if response.should_close() => keep = false,
                        None => {}
                    }
                } else {
                    keep = false;
                }
            }
            Dialog::ConfirmDeleteServer(id) => {
                let name = self.profiles.server(id).map(|s| s.name.clone());
                match name {
                    None => keep = false,
                    Some(name) => {
                        let from_sub = self.profiles.server(id).is_some_and(|s| s.subscription_id.is_some());
                        let text = if from_sub { "Сервер из подписки вернётся после её обновления." } else { "Это действие нельзя отменить." };
                        match confirm(ctx, frame, p, "vc-del-srv", &format!("Удалить сервер «{name}»?"), text) {
                            Some(true) => {
                                let i = id.clone();
                                self.delete_server(&i);
                                keep = false;
                            }
                            Some(false) => keep = false,
                            None => {}
                        }
                    }
                }
            }
            Dialog::ConfirmDeleteSubscription(id) => {
                let name = self.profiles.subscriptions.iter().find(|s| &s.id == id).map(|s| s.name.clone());
                match name {
                    None => keep = false,
                    Some(name) => match confirm(ctx, frame, p, "vc-del-sub", &format!("Удалить подписку «{name}»?"), "Все серверы этой подписки тоже будут удалены.") {
                        Some(true) => {
                            let i = id.clone();
                            self.delete_subscription(&i);
                            keep = false;
                        }
                        Some(false) => keep = false,
                        None => {}
                    },
                }
            }
            Dialog::ConfirmKillAllCores => {
                let text = "Будут завершены все процессы xray.exe, sing-box.exe и mihomo.exe на компьютере, в том числе запущенные другими VPN-клиентами. Если VPN в VC включён, он отключится.";
                match confirm_with(ctx, frame, p, "vc-kill-all", "Завершить все процессы ядер?", text, "Завершить") {
                    Some(true) => {
                        self.kill_cores(true, false);
                        keep = false;
                    }
                    Some(false) => keep = false,
                    None => {}
                }
            }
        }
        // Диалог мог быть заменён во время обработки (например, новым тостом — нет, но на всякий случай).
        if keep && matches!(self.dialog, Dialog::None) {
            self.dialog = dialog;
        }
    }

    fn toasts_ui(&self, ctx: &egui::Context, p: &Palette) {
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::unique("vc-toasts")).anchor(egui::Align2::RIGHT_BOTTOM, vec2(-16.0, -16.0)).order(egui::Order::Foreground).interactable(false).show(ctx, |ui| {
            ui.set_max_width(380.0);
            ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                for t in self.toasts.iter().rev() {
                    let edge = match t.kind {
                        ToastKind::Info => p.muted,
                        ToastKind::Success => p.accent,
                        ToastKind::Error => p.danger,
                    };
                    let r = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin { left: 20, right: 14, top: 10, bottom: 10 })
                        .shadow(ui.visuals().popup_shadow)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(&t.text).color(p.text).size(13.0)).wrap());
                        });
                    let rect = r.response.rect;
                    let stripe = egui::Rect::from_min_max(egui::pos2(rect.left() + 8.0, rect.top() + 10.0), egui::pos2(rect.left() + 11.0, rect.bottom() - 10.0));
                    ui.painter().rect_filled(stripe, CornerRadius::same(2), edge);
                    ui.add_space(6.0);
                }
            });
        });
    }
}

fn confirm(ctx: &egui::Context, frame: egui::Frame, p: &Palette, id: &str, title: &str, text: &str) -> Option<bool> {
    confirm_with(ctx, frame, p, id, title, text, "Удалить")
}

fn confirm_with(ctx: &egui::Context, frame: egui::Frame, p: &Palette, id: &str, title: &str, text: &str, action: &str) -> Option<bool> {
    let r = egui::Modal::new(egui::Id::unique(id)).frame(frame).show(ctx, |ui| {
        ui.set_width(400.0);
        ui.label(RichText::new(title).font(strong(17.0)));
        ui.label(RichText::new(text).color(p.muted));
        ui.add_space(10.0);
        let mut res = None;
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::danger_button(ui, p, action).clicked() {
                res = Some(true);
            }
            if ui.button("Отмена").clicked() {
                res = Some(false);
            }
        });
        res
    });
    match r.inner {
        Some(v) => Some(v),
        None if r.should_close() => Some(false),
        None => None,
    }
}

fn empty_state(ui: &mut Ui, p: &Palette, title: &str, text: &str) {
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).font(strong(17.0)).color(p.text));
        ui.add_space(4.0);
        ui.set_max_width(440.0);
        ui.add(egui::Label::new(RichText::new(text).color(p.muted)).wrap());
    });
}

fn ping_label(ui: &mut Ui, p: &Palette, state: Option<&PingState>) {
    match state {
        Some(PingState::Ok(ms)) => {
            let color = if *ms < 150 { p.accent } else if *ms < 400 { p.warn } else { p.danger };
            ui.label(RichText::new(format!("{ms} мс")).color(color).monospace());
        }
        Some(PingState::Pending) => {
            ui.add(egui::Spinner::new().size(14.0).color(p.muted));
        }
        Some(PingState::Err(_)) => {
            ui.label(RichText::new("н/о").color(p.danger).size(12.5).monospace())
                .on_hover_text("Нет ответа от сервера.");
        }
        None => {
            ui.label(RichText::new("— мс").color(p.muted).monospace());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn server_row(
    ui: &mut Ui,
    p: &Palette,
    s: &vc::model::Server,
    selected: bool,
    active: bool,
    source: &str,
    ping: Option<&PingState>,
    country: Option<&(String, String)>,
    flag_texture: Option<&egui::TextureHandle>,
    h: f32,
    actions: &mut Vec<Action>,
) {
    let width = ui.available_width();
    let (row, _) = ui.allocate_exact_size(vec2(width, h), Sense::hover());
    let buttons_w = 390.0_f32.min(width * 0.6);
    let main = egui::Rect::from_min_max(row.min, egui::pos2(row.max.x - buttons_w, row.max.y));
    let main_resp = ui.interact(main, ui.scope_id().with(("srv", &s.id)), Sense::click());
    let hovered = ui.rect_contains_pointer(row);

    let fill = if selected { p.accent_soft } else if hovered { p.surface_hover } else { p.surface };
    let stroke = if selected { Stroke::new(1.0, p.accent.gamma_multiply(0.6)) } else { Stroke::new(1.0, p.border) };
    ui.painter().rect(row, CornerRadius::same(8), fill, stroke, egui::StrokeKind::Inside);

    // Левая часть: индикатор выбора, имя и описание.
    let painter = ui.painter_at(main);
    let cx = main.left() + 18.0;
    if selected {
        painter.circle_filled(egui::pos2(cx, main.center().y), 5.0, p.accent);
    } else {
        painter.circle_stroke(egui::pos2(cx, main.center().y), 5.0, Stroke::new(1.5, p.border));
    }
    let flag_rect = egui::Rect::from_min_size(egui::pos2(main.left() + 30.0, main.top() + 10.0), vec2(24.0, 16.0));
    if let (Some((_, country_name)), Some(flag)) = (country, flag_texture) {
        painter.image(
            flag.id(),
            flag_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
        painter.rect_stroke(flag_rect, CornerRadius::same(2), Stroke::new(0.6, p.border), egui::StrokeKind::Inside);
        ui.interact(flag_rect, ui.scope_id().with(("country-flag", &s.id)), Sense::hover())
            .on_hover_text(country_name.as_str());
    }
    let text_x = main.left() + 60.0;
    let max_w = (main.width() - 68.0).max(40.0);
    let name_w = if active { max_w - 80.0 } else { max_w };
    let name_galley = truncate(ui, &s.name, strong(14.5), p.text, name_w.max(40.0));
    painter.galley(egui::pos2(text_x, main.top() + 10.0), name_galley, p.text);
    let sub = format!("{} · {} · {}", s.summary(), s.endpoint(), source);
    let sub_galley = truncate(ui, &sub, egui::FontId::proportional(12.5), p.muted, max_w);
    painter.galley(egui::pos2(text_x, main.top() + 32.0), sub_galley, p.muted);
    if active {
        let badge = "активен";
        let g = ui.painter().layout_no_wrap(badge.into(), egui::FontId::proportional(11.5), p.on_accent);
        let r = egui::Rect::from_min_size(egui::pos2(main.right() - g.size().x - 18.0, main.top() + 10.0), g.size() + vec2(10.0, 4.0));
        painter.rect_filled(r, CornerRadius::same(4), p.accent);
        painter.galley(r.min + vec2(5.0, 2.0), g, p.on_accent);
    }
    if main_resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if main_resp.double_clicked() {
        actions.push(Action::SelectAndConnect(s.id.clone()));
    } else if main_resp.clicked() {
        actions.push(Action::Select(s.id.clone()));
    }
    main_resp.on_hover_text("Нажмите, чтобы выбрать. Двойной щелчок — выбрать и подключиться.");

    // Правая часть: пинг и кнопки — отдельная область, не вложенная в кликабельную строку.
    let btn_rect = egui::Rect::from_min_max(egui::pos2(main.right(), row.top()), egui::pos2(row.right() - 10.0, row.bottom()));
    ui.scope_builder(egui::UiBuilder::new().max_rect(btn_rect).layout(Layout::right_to_left(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if ui.add(egui::Button::new(RichText::new("Удалить").size(12.5).color(p.danger)).min_size(vec2(0.0, 26.0))).clicked() {
            actions.push(Action::AskDeleteServer(s.id.clone()));
        }
        if widgets::small_button(ui, "Изменить").clicked() {
            actions.push(Action::Edit(s.id.clone()));
        }
        if widgets::small_button(ui, "Копировать").on_hover_text("Скопировать ссылку сервера").clicked() {
            actions.push(Action::CopyLink(s.id.clone()));
        }
        if widgets::small_button(ui, "Пинг").clicked() {
            actions.push(Action::Ping(s.id.clone()));
        }
        ui.add_space(4.0);
        ui.allocate_ui_with_layout(vec2(72.0, h), Layout::right_to_left(Align::Center), |ui| {
            ui.set_width(72.0);
            ping_label(ui, p, ping);
        });
    });
}

/// Обрезает текст с многоточием, чтобы он поместился в одну строку.
fn truncate(ui: &Ui, text: &str, font: egui::FontId, color: Color32, max_w: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(text.to_string(), egui::TextFormat::simple(font, color));
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
    ui.painter().layout_job(job)
}

/// Имя сервера для баннера: не длиннее 32 символов.
fn short_name(name: &str) -> String {
    if name.chars().count() > 32 { format!("{}…", name.chars().take(31).collect::<String>()) } else { name.to_string() }
}
