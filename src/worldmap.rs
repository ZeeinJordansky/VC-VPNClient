//! Точечная карта мира для главной страницы.
//!
//! `assets/world_mask.bin` — битовая маска суши на сетке 1,5° × 1,5°
//! (широты от 84° с. ш. до 57° ю. ш., Антарктида не показывается), построенная
//! из Natural Earth 1:110m Land (общественное достояние). Проекция —
//! равнопромежуточная: долгота и широта линейно переводятся в доли ширины/высоты.

pub const STEP_DEG: f64 = 1.5;
pub const LAT_TOP: f64 = 84.0;
pub const LAT_BOTTOM: f64 = -57.0;
pub const COLS: usize = 240;
pub const ROWS: usize = 94;

static MASK: &[u8] = include_bytes!("../assets/world_mask.bin");

const _: () = assert!(MASK.len() == (COLS * ROWS).div_ceil(8));

pub fn is_land(col: usize, row: usize) -> bool {
    if col >= COLS || row >= ROWS {
        return false;
    }
    let k = row * COLS + col;
    MASK[k / 8] >> (k % 8) & 1 == 1
}

/// Ячейки суши (столбец, строка).
pub fn land_cells() -> impl Iterator<Item = (usize, usize)> {
    (0..ROWS).flat_map(|r| (0..COLS).map(move |c| (c, r))).filter(|&(c, r)| is_land(c, r))
}

/// Координаты точки в долях ширины и высоты карты (0..1). Широты за
/// пределами карты прижимаются к краю, чтобы маркер оставался видимым.
pub fn project(lat: f64, lon: f64) -> (f32, f32) {
    let x = ((lon + 180.0) / 360.0).clamp(0.0, 1.0);
    let y = ((LAT_TOP - lat) / (LAT_TOP - LAT_BOTTOM)).clamp(0.0, 1.0);
    (x as f32, y as f32)
}

/// Отношение ширины карты к высоте.
pub fn aspect() -> f32 {
    COLS as f32 / ROWS as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell_of(lat: f64, lon: f64) -> (usize, usize) {
        (((lon + 180.0) / STEP_DEG) as usize, ((LAT_TOP - lat) / STEP_DEG) as usize)
    }

    #[test]
    fn known_places_are_land_and_oceans_are_water() {
        for (name, lat, lon) in [("Москва", 55.75, 37.6), ("Франкфурт", 50.1, 8.7), ("Чикаго", 41.9, -87.6), ("Пекин", 39.9, 116.4), ("Сан-Паулу", -23.5, -46.6)] {
            let (c, r) = cell_of(lat, lon);
            assert!(is_land(c, r), "{name} должна быть сушей");
        }
        for (name, lat, lon) in [("Атлантика", 30.0, -40.0), ("Тихий океан", 0.0, -140.0), ("Индийский", -20.0, 80.0)] {
            let (c, r) = cell_of(lat, lon);
            assert!(!is_land(c, r), "{name} должен быть водой");
        }
        assert!(!is_land(COLS, 0));
    }

    #[test]
    fn projection_bounds() {
        assert_eq!(project(LAT_TOP, -180.0), (0.0, 0.0));
        assert_eq!(project(LAT_BOTTOM, 180.0), (1.0, 1.0));
        assert_eq!(project(-89.0, 0.0).1, 1.0);
        let n = land_cells().count();
        assert!(n > 5000 && n < 9000, "{n}");
    }
}
