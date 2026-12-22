use egui::{
    epaint::{ClippedPrimitive, ImageData, Primitive, Vertex},
    Color32, Pos2, Rect, TextureId, TexturesDelta,
};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Paint {
    textures: BTreeMap<TextureId, Image>,
}

struct Image {
    width: usize,
    height: usize,
    pixels: Vec<Color32>,
}

impl Paint {
    pub fn draw(
        &mut self,
        pixels: &mut [u32],
        size: [usize; 2],
        scale: f32,
        shapes: &[ClippedPrimitive],
        changes: TexturesDelta,
    ) -> Option<()> {
        for (id, delta) in changes.set {
            let [width, height] = delta.image.size();
            let pixels = match delta.image {
                ImageData::Color(image) => image.pixels.clone(),
                ImageData::Font(image) => image.srgba_pixels(None).collect(),
            };
            if let Some([x, y]) = delta.pos {
                let at = self.textures.get_mut(&id)?;
                if x.checked_add(width)? > at.width || y.checked_add(height)? > at.height {
                    return None;
                }
                for (line, row) in pixels.chunks_exact(width).enumerate() {
                    let offset = (y + line) * at.width + x;
                    at.pixels[offset..offset + width].copy_from_slice(row);
                }
            } else {
                self.textures.insert(
                    id,
                    Image {
                        width,
                        height,
                        pixels,
                    },
                );
            }
        }
        pixels.fill(0x001b1f26);
        let screen = Rect::from_min_max(Pos2::ZERO, egui::pos2(size[0] as f32, size[1] as f32));
        for shape in shapes {
            let Primitive::Mesh(mesh) = &shape.primitive else {
                return None;
            };
            let texture = self.textures.get(&mesh.texture_id)?;
            let clip = Rect::from_min_max(shape.clip_rect.min * scale, shape.clip_rect.max * scale)
                .intersect(screen);
            for triangle in mesh.indices.chunks_exact(3) {
                let vertices =
                    [triangle[0], triangle[1], triangle[2]].map(|i| mesh.vertices[i as usize]);
                draw_triangle(pixels, size[0], clip, scale, texture, vertices);
            }
        }
        for id in changes.free {
            self.textures.remove(&id);
        }
        Some(())
    }
}

fn edge(a: Pos2, b: Pos2, p: Pos2) -> f32 {
    (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
}

fn draw_triangle(
    dst: &mut [u32],
    stride: usize,
    clip: Rect,
    scale: f32,
    image: &Image,
    mut v: [Vertex; 3],
) {
    let mut positions = v.map(|v| v.pos * scale);
    let mut area = edge(positions[0], positions[1], positions[2]);
    if !area.is_finite() || area.abs() < f32::EPSILON {
        return;
    }
    if area < 0.0 {
        v.swap(1, 2);
        positions.swap(1, 2);
        area = -area;
    }
    let b = Rect::from_points(&positions).intersect(clip);
    if b.is_negative() {
        return;
    }
    let colors = v.map(|v| v.color.to_array());
    let edges = [
        (positions[1], positions[2]),
        (positions[2], positions[0]),
        (positions[0], positions[1]),
    ];
    let inclusive = edges.map(|(a, b)| a.y < b.y || (a.y == b.y && a.x > b.x));
    let inv_area = area.recip();
    for y in b.min.y.floor() as usize..b.max.y.ceil() as usize {
        for x in b.min.x.floor() as usize..b.max.x.ceil() as usize {
            let p = egui::pos2(x as f32 + 0.5, y as f32 + 0.5);
            if !clip.contains(p) {
                continue;
            }
            let e = edges.map(|(a, b)| edge(a, b, p));
            if e.iter()
                .zip(inclusive)
                .any(|(&n, inclusive)| n < 0.0 || (n == 0.0 && !inclusive))
            {
                continue;
            }
            let w = e.map(|n| n * inv_area);
            let u = w[0] * v[0].uv.x + w[1] * v[1].uv.x + w[2] * v[2].uv.x;
            let v_coord = w[0] * v[0].uv.y + w[1] * v[1].uv.y + w[2] * v[2].uv.y;
            let tx = ((u * image.width as f32) as usize).min(image.width - 1);
            let ty = ((v_coord * image.height as f32) as usize).min(image.height - 1);
            let texel = image.pixels[ty * image.width + tx].to_array();
            let src = std::array::from_fn::<_, 4, _>(|i| {
                let color = w[0] * f32::from(colors[0][i])
                    + w[1] * f32::from(colors[1][i])
                    + w[2] * f32::from(colors[2][i]);
                (color * f32::from(texel[i]) / 255.0).round() as u32
            });
            let pixel = &mut dst[y * stride + x];
            let blend = |channel: usize, shift: u32| {
                (src[channel] + (((*pixel >> shift) & 255) * (255 - src[3]) + 127) / 255).min(255)
                    << shift
            };
            *pixel = blend(0, 16) | blend(1, 8) | blend(2, 0);
        }
    }
}
