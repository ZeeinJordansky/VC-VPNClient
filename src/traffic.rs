//! Счётчики входящего и исходящего трафика сетевых адаптеров Windows.
//!
//! Значения агрегируются по активным Ethernet/Wi-Fi интерфейсам и измеряются
//! относительно момента подключения VC. Это общий трафик адаптеров, а не
//! точный счётчик пакетов, прошедших через VPN-ядро.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficTotals {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, Default)]
pub struct TrafficMeter {
    previous: Option<TrafficSnapshot>,
    totals: TrafficTotals,
}

impl TrafficMeter {
    /// Начинает новый интервал измерения при подключении VPN.
    pub fn start(&mut self) -> Result<(), String> {
        let current = snapshot()?;
        self.previous = Some(current);
        self.totals = TrafficTotals::default();
        Ok(())
    }

    /// Добавляет дельту системных счётчиков с момента предыдущего замера.
    pub fn sample(&mut self) -> Result<(), String> {
        let current = snapshot()?;
        self.update_with_snapshot(current);
        Ok(())
    }

    /// Сбрасывает состояние после отключения.
    pub fn stop(&mut self) {
        self.previous = None;
        self.totals = TrafficTotals::default();
    }

    pub fn totals(&self) -> TrafficTotals {
        self.totals
    }

    pub fn is_active(&self) -> bool {
        self.previous.is_some()
    }

    fn update_with_snapshot(&mut self, current: TrafficSnapshot) {
        if let Some(previous) = self.previous {
            self.totals.received_bytes = self.totals.received_bytes
                .saturating_add(current.received_bytes.saturating_sub(previous.received_bytes));
            self.totals.sent_bytes = self.totals.sent_bytes
                .saturating_add(current.sent_bytes.saturating_sub(previous.sent_bytes));
        }
        self.previous = Some(current);
    }
}

/// Возвращает суммарные счётчики активных Ethernet и Wi-Fi адаптеров.
pub fn snapshot() -> Result<TrafficSnapshot, String> {
    #[cfg(windows)]
    {
        windows::snapshot()
    }
    #[cfg(not(windows))]
    {
        Err("Счётчики сетевых адаптеров доступны только в Windows".into())
    }
}

#[cfg(windows)]
mod windows {
    use super::TrafficSnapshot;
    use std::ffi::c_void;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::NetworkManagement::Ndis::NET_IF_OPER_STATUS_UP;

    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;

    pub(super) fn snapshot() -> Result<TrafficSnapshot, String> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let status = unsafe { GetIfTable2(&mut table) };
        if status != 0 {
            if !table.is_null() {
                unsafe { FreeMibTable(table.cast::<c_void>()) };
            }
            return Err(format!("GetIfTable2 завершился с кодом {status}"));
        }
        if table.is_null() {
            return Err("Windows не вернула таблицу сетевых адаптеров".into());
        }

        let result = unsafe {
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            rows.iter()
                .filter(|row| {
                    row.OperStatus == NET_IF_OPER_STATUS_UP
                        && matches!(row.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                })
                .fold(TrafficSnapshot::default(), |mut total, row| {
                    total.received_bytes = total.received_bytes.saturating_add(row.InOctets);
                    total.sent_bytes = total.sent_bytes.saturating_add(row.OutOctets);
                    total
                })
        };
        unsafe { FreeMibTable(table.cast::<c_void>()) };
        Ok(result)
    }
}

/// Форматирует число байтов в удобную для интерфейса единицу измерения.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_meter_accumulates_counter_deltas() {
        let mut meter = TrafficMeter::default();
        meter.update_with_snapshot(TrafficSnapshot { received_bytes: 100, sent_bytes: 50 });
        meter.update_with_snapshot(TrafficSnapshot { received_bytes: 180, sent_bytes: 90 });
        meter.update_with_snapshot(TrafficSnapshot { received_bytes: 220, sent_bytes: 115 });
        assert_eq!(meter.totals(), TrafficTotals { received_bytes: 120, sent_bytes: 65 });
    }

    #[test]
    fn traffic_meter_ignores_counter_resets_instead_of_underflowing() {
        let mut meter = TrafficMeter::default();
        meter.update_with_snapshot(TrafficSnapshot { received_bytes: 500, sent_bytes: 500 });
        meter.update_with_snapshot(TrafficSnapshot { received_bytes: 10, sent_bytes: 20 });
        assert_eq!(meter.totals(), TrafficTotals::default());
    }

    #[test]
    fn byte_format_uses_binary_units() {
        assert_eq!(format_bytes(512), "512 Б");
        assert_eq!(format_bytes(1536), "1.5 КБ");
        assert_eq!(format_bytes(1_048_576), "1.0 МБ");
    }
}
