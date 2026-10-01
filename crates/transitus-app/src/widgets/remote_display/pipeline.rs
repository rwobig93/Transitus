//! The wgpu side: the framebuffer texture (uploaded per dirty rectangle) and the pointer
//! shape, each drawn as one textured quad.
//!
//! # Uploads
//!
//! `prepare` takes the framebuffer's dirty rectangles and writes only those texels
//! (`Queue::write_texture` straight from the framebuffer rows, no staging copy of our own). A
//! new texture (first frame, resize, a display seen by this renderer for the first time) gets
//! a full upload instead. A frame without changes writes nothing.
//!
//! One renderer consumes a framebuffer's dirty region: showing the same framebuffer in two
//! windows at once would starve one of them, which is why per-monitor displays (7-3/7-6) each
//! own a framebuffer.
//!
//! # Sharpness
//!
//! iced sets the viewport to the widget bounds times the scale factor, fractional at 1.25x or
//! 1.5x. [`Area`] snaps the image to whole physical pixels, and a pixel-exact placement (a
//! whole scale factor) samples with a nearest filter, so 1:1 and integer scaling never blur.
//! Other factors filter linearly.
//!
//! # Lifetime
//!
//! Resources are keyed by display id and hold a `Weak` to the display's token; `trim` (called
//! by iced after every frame) frees those of displays that no longer exist.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};

use iced::widget::shader::{self, Viewport};
use iced::{Point, Rectangle, wgpu};
use transitus_display::framebuffer::BYTES_PER_PIXEL;
use transitus_display::{CursorImage, Placement, Rect, ScaleMode, SharedFramebuffer};

const SHADER: &str = include_str!("shader.wgsl");
/// Size of `Quad` in `shader.wgsl`.
const QUAD_BYTES: usize = 32;

/// The scale factor `prepare` last drew with, shared with the widget (f32 bits, 0 = none yet).
#[derive(Clone, Debug, Default)]
pub struct ObservedScale(Arc<AtomicU32>);

impl ObservedScale {
    pub fn get(&self) -> Option<f32> {
        let bits = self.0.load(Ordering::Relaxed);
        (bits != 0).then(|| f32::from_bits(bits))
    }

    fn set(&self, scale: f32) {
        self.0.store(scale.to_bits(), Ordering::Relaxed);
    }
}

/// The widget area in physical pixels, snapped to whole pixels of the render target.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Area {
    /// From the (fractional) viewport origin to the first whole pixel.
    pub shift: (f32, f32),
    /// Whole pixels inside the widget.
    pub size: (f32, f32),
    viewport: (f32, f32),
}

impl Area {
    pub fn new(bounds: Rectangle, scale: f32) -> Self {
        let (x, y) = (bounds.x * scale, bounds.y * scale);
        let (w, h) = (bounds.width * scale, bounds.height * scale);
        Self {
            shift: (x.ceil() - x, y.ceil() - y),
            size: (
                ((x + w).floor() - x.ceil()).max(0.0),
                ((y + h).floor() - y.ceil()).max(0.0),
            ),
            viewport: (w.max(f32::MIN_POSITIVE), h.max(f32::MIN_POSITIVE)),
        }
    }

    /// A point given in logical pixels relative to the widget, in area pixels.
    pub fn point(&self, logical: Point, scale: f32) -> (f32, f32) {
        (
            logical.x * scale - self.shift.0,
            logical.y * scale - self.shift.1,
        )
    }

    /// Normalized device coordinates (left, top, right, bottom) of a rectangle in area pixels.
    pub fn ndc(&self, x: f32, y: f32, width: f32, height: f32) -> [f32; 4] {
        let nx = |px: f32| (px + self.shift.0) / self.viewport.0 * 2.0 - 1.0;
        let ny = |py: f32| 1.0 - (py + self.shift.1) / self.viewport.1 * 2.0;
        [nx(x), ny(y), nx(x + width), ny(y + height)]
    }
}

fn pack_quad(ndc: [f32; 4], opaque: bool) -> [u8; QUAD_BYTES] {
    let mut out = [0_u8; QUAD_BYTES];
    let values = [ndc[0], ndc[1], ndc[2], ndc[3], f32::from(u8::from(opaque))];
    for (i, value) in values.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    out
}

/// The pointer shape to draw this frame.
#[derive(Clone, Debug)]
pub struct CursorLayer {
    pub image: Arc<CursorImage>,
    /// Changes whenever the shape does.
    pub generation: u64,
    /// The local pointer, logical pixels relative to the widget.
    pub pointer: Point,
}

/// One display's frame as handed to iced.
#[derive(Debug)]
pub struct DisplayPrimitive {
    pub id: u64,
    /// Alive while the display exists; the pipeline frees resources once it is dead.
    pub token: Weak<()>,
    pub framebuffer: SharedFramebuffer,
    pub observed_scale: ObservedScale,
    pub mode: ScaleMode,
    pub negotiated_scale: f32,
    pub cursor: Option<CursorLayer>,
}

impl shader::Primitive for DisplayPrimitive {
    type Pipeline = Pipeline;

    fn prepare(
        &self,
        pipeline: &mut Pipeline,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        bounds: &Rectangle,
        viewport: &Viewport,
    ) {
        let scale = viewport.scale_factor();
        self.observed_scale.set(scale);
        let Pipeline {
            displays,
            layout,
            format,
            ..
        } = pipeline;
        let gpu = displays.entry(self.id).or_insert_with(|| GpuDisplay {
            token: self.token.clone(),
            image: None,
            image_generation: 0,
            cursor: None,
            cursor_generation: 0,
            cursor_visible: false,
            exact: true,
        });
        let ctx = LayerContext {
            device,
            layout,
            format: *format,
        };

        let mut framebuffer = self.framebuffer.lock();
        let size = (framebuffer.width(), framebuffer.height());
        let limit = device.limits().max_texture_dimension_2d;
        if size.0 > limit || size.1 > limit {
            if gpu.image.take().is_some() {
                tracing::warn!(
                    ?size,
                    limit,
                    "remote framebuffer exceeds the GPU texture limit"
                );
            }
            return;
        }
        let dirty = framebuffer.take_dirty();
        match &gpu.image {
            Some(image)
                if image.size == size && gpu.image_generation == framebuffer.generation() =>
            {
                for rect in dirty {
                    image.upload(queue, framebuffer.pixels(), size.0, rect);
                }
            }
            _ => {
                let image = Layer::new(&ctx, size, "transitus.remote_display.image");
                image.upload(queue, framebuffer.pixels(), size.0, framebuffer.bounds());
                gpu.image = Some(image);
                gpu.image_generation = framebuffer.generation();
            }
        }
        drop(framebuffer);

        let area = Area::new(*bounds, scale);
        let placement = Placement::new(self.mode, area.size, size, scale, self.negotiated_scale);
        gpu.exact = placement.is_pixel_exact();
        if let Some(image) = &mut gpu.image {
            let ndc = area.ndc(
                placement.x,
                placement.y,
                placement.width(),
                placement.height(),
            );
            image.set_quad(queue, pack_quad(ndc, true));
        }

        gpu.cursor_visible = false;
        let Some(cursor) = &self.cursor else {
            return;
        };
        let pointer = area.point(cursor.pointer, scale);
        let (Some(quad), Some(_)) = (
            cursor.image.quad(pointer, &placement),
            placement.to_remote(pointer.0, pointer.1),
        ) else {
            return;
        };
        let shape = (cursor.image.width(), cursor.image.height());
        if gpu.cursor.is_none() || gpu.cursor_generation != cursor.generation {
            let layer = Layer::new(&ctx, shape, "transitus.remote_display.cursor");
            layer.upload(
                queue,
                cursor.image.rgba(),
                shape.0,
                Rect::new(0, 0, shape.0, shape.1),
            );
            gpu.cursor = Some(layer);
            gpu.cursor_generation = cursor.generation;
        }
        if let Some(layer) = &mut gpu.cursor {
            let ndc = area.ndc(quad.x, quad.y, quad.width, quad.height);
            layer.set_quad(queue, pack_quad(ndc, false));
            gpu.cursor_visible = true;
        }
    }

    fn draw(&self, pipeline: &Pipeline, pass: &mut wgpu::RenderPass<'_>) -> bool {
        let Some(gpu) = pipeline.displays.get(&self.id) else {
            return true;
        };
        let Some(image) = &gpu.image else {
            return true;
        };
        pass.set_pipeline(&pipeline.render);
        let sampler = if gpu.exact {
            &pipeline.nearest
        } else {
            &pipeline.linear
        };
        pass.set_bind_group(1, sampler, &[]);
        pass.set_bind_group(0, &image.bind_group, &[]);
        pass.draw(0..6, 0..1);
        if let Some(cursor) = gpu.cursor.as_ref().filter(|_| gpu.cursor_visible) {
            pass.set_bind_group(0, &cursor.bind_group, &[]);
            pass.draw(0..6, 0..1);
        }
        true
    }
}

struct LayerContext<'a> {
    device: &'a wgpu::Device,
    layout: &'a wgpu::BindGroupLayout,
    format: wgpu::TextureFormat,
}

/// A texture with its quad uniform and bind group.
struct Layer {
    texture: wgpu::Texture,
    uniform: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
    size: (u32, u32),
    quad: Option<[u8; QUAD_BYTES]>,
}

impl Layer {
    fn new(ctx: &LayerContext<'_>, size: (u32, u32), label: &str) -> Self {
        let texture = ctx.device.create_texture(&wgpu::TextureDescriptor {
            label: Some(label),
            size: extent(size.0, size.1),
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: ctx.format,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let uniform = ctx.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some(label),
            size: QUAD_BYTES as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        let bind_group = ctx.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some(label),
            layout: ctx.layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
            ],
        });
        Self {
            texture,
            uniform,
            bind_group,
            size,
            quad: None,
        }
    }

    /// Writes `rect` of `pixels` (rows of `row_pixels` RGBA pixels) to the same texels.
    fn upload(&self, queue: &wgpu::Queue, pixels: &[u8], row_pixels: u32, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        let offset = (u64::from(rect.y) * u64::from(row_pixels) + u64::from(rect.x))
            * BYTES_PER_PIXEL as u64;
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.texture,
                mip_level: 0,
                origin: wgpu::Origin3d {
                    x: rect.x,
                    y: rect.y,
                    z: 0,
                },
                aspect: wgpu::TextureAspect::All,
            },
            pixels,
            wgpu::TexelCopyBufferLayout {
                offset,
                bytes_per_row: Some(row_pixels * BYTES_PER_PIXEL as u32),
                rows_per_image: Some(rect.height),
            },
            extent(rect.width, rect.height),
        );
    }

    fn set_quad(&mut self, queue: &wgpu::Queue, quad: [u8; QUAD_BYTES]) {
        if self.quad != Some(quad) {
            queue.write_buffer(&self.uniform, 0, &quad);
            self.quad = Some(quad);
        }
    }
}

fn extent(width: u32, height: u32) -> wgpu::Extent3d {
    wgpu::Extent3d {
        width,
        height,
        depth_or_array_layers: 1,
    }
}

struct GpuDisplay {
    token: Weak<()>,
    image: Option<Layer>,
    image_generation: u64,
    cursor: Option<Layer>,
    cursor_generation: u64,
    cursor_visible: bool,
    /// Nearest sampling (pixel-exact placement) or linear.
    exact: bool,
}

/// Shared wgpu state for every remote display (one per iced renderer engine).
pub struct Pipeline {
    render: wgpu::RenderPipeline,
    layout: wgpu::BindGroupLayout,
    nearest: wgpu::BindGroup,
    linear: wgpu::BindGroup,
    /// Texture format: sRGB when the target is, so sampling and writing round-trip exactly.
    format: wgpu::TextureFormat,
    displays: HashMap<u64, GpuDisplay>,
}

impl shader::Pipeline for Pipeline {
    fn new(device: &wgpu::Device, _queue: &wgpu::Queue, format: wgpu::TextureFormat) -> Self {
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("transitus.remote_display.layer"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
            ],
        });
        let sampler_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("transitus.remote_display.sampler"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                count: None,
            }],
        });
        let sampler_group = |filter: wgpu::FilterMode| {
            let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
                label: Some("transitus.remote_display.sampler"),
                mag_filter: filter,
                min_filter: filter,
                ..wgpu::SamplerDescriptor::default()
            });
            device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("transitus.remote_display.sampler"),
                layout: &sampler_layout,
                entries: &[wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::Sampler(&sampler),
                }],
            })
        };
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("transitus.remote_display.layout"),
            bind_group_layouts: &[&layout, &sampler_layout],
            push_constant_ranges: &[],
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("transitus.remote_display.shader"),
            source: wgpu::ShaderSource::Wgsl(Cow::Borrowed(SHADER)),
        });
        let render = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("transitus.remote_display"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &module,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &module,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format,
                    blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        Self {
            render,
            layout,
            nearest: sampler_group(wgpu::FilterMode::Nearest),
            linear: sampler_group(wgpu::FilterMode::Linear),
            format: if format.is_srgb() {
                wgpu::TextureFormat::Rgba8UnormSrgb
            } else {
                wgpu::TextureFormat::Rgba8Unorm
            },
            displays: HashMap::new(),
        }
    }

    fn trim(&mut self) {
        self.displays.retain(|_, gpu| gpu.token.strong_count() > 0);
    }
}

#[cfg(test)]
mod tests {
    use iced::Size;

    use super::*;

    #[test]
    fn area_snaps_to_whole_target_pixels() {
        let area = Area::new(
            Rectangle::new(Point::new(3.3, 2.0), Size::new(100.0, 50.0)),
            1.5,
        );
        // Viewport starts at 4.95: the first whole pixel is 5.
        assert!((area.shift.0 - 0.05).abs() < 1e-4);
        assert_eq!(area.shift.1, 0.0);
        // 4.95 + 150 = 154.95: whole pixels 5..154.
        assert_eq!(area.size, (149.0, 75.0));
        let [left, top, right, bottom] = area.ndc(0.0, 0.0, 149.0, 75.0);
        assert!((left - (-1.0 + 2.0 * 0.05 / 150.0)).abs() < 1e-5);
        assert_eq!(top, 1.0);
        assert!(right < 1.0 && (bottom - -1.0).abs() < 1e-6);
    }

    #[test]
    fn quads_pack_in_shader_order() {
        let packed = pack_quad([-1.0, 1.0, 0.5, -0.5], true);
        let at = |i: usize| f32::from_le_bytes(packed[i * 4..i * 4 + 4].try_into().expect("4"));
        assert_eq!(
            [at(0), at(1), at(2), at(3), at(4)],
            [-1.0, 1.0, 0.5, -0.5, 1.0]
        );
        assert_eq!(pack_quad([0.0; 4], false)[16..20], 0.0_f32.to_le_bytes());
    }
}
