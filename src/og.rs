use crate::config::Config;
use crate::homepage::escape_markup;
use crate::nip11::SUPPORTED_NIPS;

const WIDTH: u32 = 1200;
const HEIGHT: u32 = 630;

pub fn generate(config: &Config) -> Vec<u8> {
    let svg = build_svg(config);
    rasterize(&svg)
}

fn build_svg(config: &Config) -> String {
    let name = escape_markup(&config.name);
    let description = escape_markup(&config.description);

    let x = 120.0;
    let content_w = 600.0;
    let font = "Geist Mono, monospace";

    let pill_font = 18.0;
    let char_w = 10.5;
    let pill_px = 12.0;
    let pill_py = 8.0;
    let pill_h = pill_font + 2.0 * pill_py;
    let gap_x = 9.0;
    let gap_y = 10.0;
    let pills_y = 355.0;

    let mut pills = String::new();
    let mut cx = 0.0;
    let mut cy = 0.0;

    for (number, label) in SUPPORTED_NIPS {
        let text_len = format!("{number:02} {label}").len();
        let pill_w = text_len as f64 * char_w + 2.0 * pill_px;

        if cx > 0.0 && cx + pill_w > content_w {
            cx = 0.0;
            cy += pill_h + gap_y;
        }

        let px = x + cx;
        let py = pills_y + cy;
        let number_x = px + pill_px;
        let label_x = number_x + 3.0 * char_w;
        let text_y = py + pill_py + pill_font * 0.78;

        pills.push_str(&format!(
            r##"<rect x="{px}" y="{py}" width="{pill_w}" height="{pill_h}" rx="4" fill="none" stroke="#fafafa" stroke-opacity="0.12" stroke-width="1"/><text x="{number_x}" y="{text_y}" font-family="{font}" font-size="{pill_font}" fill="#f7931a">{number:02}</text><text x="{label_x}" y="{text_y}" font-family="{font}" font-size="{pill_font}" fill="#fafafa">{label}</text>"##,
        ));

        cx += pill_w + gap_x;
    }

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}"><rect width="{WIDTH}" height="{HEIGHT}" fill="#0a0a0a"/><text x="{x}" y="205" font-family="{font}" font-size="52" font-weight="700" fill="#fafafa">{name}</text><text x="{x}" y="250" font-family="{font}" font-size="24" fill="#fafafa" fill-opacity="0.5">{description}</text><text x="{x}" y="330" font-family="{font}" font-size="14" fill="#fafafa" fill-opacity="0.35" letter-spacing="1.4">SUPPORTED NIPS</text>{pills}</svg>"##,
    )
}

fn rasterize(svg: &str) -> Vec<u8> {
    let mut fontdb = resvg::usvg::fontdb::Database::new();

    for path in ["public/GeistMono-Regular.ttf", "public/GeistMono-Bold.ttf"] {
        match std::fs::read(path) {
            Ok(data) => {
                let before = fontdb.len();
                fontdb.load_font_data(data);
                if fontdb.len() == before {
                    eprintln!("warning: failed to load font from {path}");
                }
            }
            Err(e) => eprintln!("warning: could not read {path}: {e}"),
        }
    }
    fontdb.set_monospace_family("Geist Mono");

    let options = resvg::usvg::Options {
        fontdb: std::sync::Arc::new(fontdb),
        ..Default::default()
    };

    let tree = resvg::usvg::Tree::from_str(svg, &options).expect("invalid OG SVG");
    let mut pixmap =
        resvg::tiny_skia::Pixmap::new(WIDTH, HEIGHT).expect("OG pixmap allocation failed");
    resvg::render(
        &tree,
        resvg::tiny_skia::Transform::default(),
        &mut pixmap.as_mut(),
    );

    pixmap.encode_png().expect("OG PNG encode failed")
}
