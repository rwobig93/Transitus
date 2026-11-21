//! The wgpu side: instanced cell quads, the glyph atlas texture and the overlay quads.
//!
//! # Split
//!
//! Deciding *what* to upload is pure and unit tested: [`Globals::new`] (pixel snapping) and
//! [`SyncState::plan`] (which atlas glyphs, which cell rows, whether the overlay or uniforms
//! changed). [`GpuTerminal::apply`] and [`TerminalPrimitive::draw`] only execute a plan, so
//! a frame with no terminal change issues no buffer or texture writes at all.
//!
//! # Draw calls
//!
//! Per terminal and frame: the background underlay, then three passes over the same
//! fixed-stride cell buffer (backgrounds, glyphs, decorations - backgrounds first so a glyph
//! overhanging into the next cell is never painted over), then the overlay quads (selection,
//! hovered link, cursor). Five instanced draws regardless of grid size.
//!
//! # Pixel snapping
//!
//! iced sets the render pass viewport to the widget bounds times the scale factor, which is
//! fractional at 1.25x/1.5x. [`Globals::new`] shifts the grid origin by the fractional part so
//! every cell and glyph edge lands on a framebuffer pixel; glyph texels map 1:1 to pixels and
//! are sampled with a nearest filter, so nothing is resampled (no blur).
//!
//! # Lifetime
//!
//! GPU resources are keyed by terminal id and hold only a `Weak` to the terminal's token;
//! [`Pipeline::trim`] (called by iced after every frame) drops the resources of terminals that
//! no longer exist, so closing a terminal frees its buffers and atlas texture deterministically.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use iced::Rectangle;
use iced::wgpu;
use iced::widget::shader::{self, Viewport};

use super::frame::{CellFrame, CellInstance, SharedFrame};
use super::glyph_atlas::{CellMetrics, GlyphUpload};
use super::overlay::{Overlay, OverlayInstance};

const SHADER: &str = include_str!("shader.wgsl");

/// Uniforms shared by every draw of one terminal (matches `Globals` in `shader.wgsl`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Globals {
    /// Render pass viewport size (widget bounds times scale), physical pixels.
    pub viewport: [f32; 2],
    /// Grid origin inside the viewport: pixel-snap shift plus padding.
    pub origin: [f32; 2],
    pub cell: [f32; 2],
    pub atlas: [f32; 2],
    /// Underline top and thickness from the cell top.
    pub underline: [f32; 2],
    pub strike: [f32; 2],
    /// Target is an sRGB format: colors must be linearized in the shader.
    pub srgb: bool,
    /// Off phase of blinking text: glyphs of BLINK cells are not drawn. A phase flip changes
    /// only this uniform, so no cell row is uploaded again.
    pub blink_off: bool,
}

impl Globals {
    pub const SIZE: usize = 64;

    pub fn new(
        bounds: Rectangle,
        scale: f32,
        metrics: &CellMetrics,
        padding: u16,
        atlas: (u16, u16),
        srgb: bool,
    ) -> Self {
        let (vx, vy) = (bounds.x * scale, bounds.y * scale);
        let pad = f32::from(padding);
        Self {
            viewport: [bounds.width * scale, bounds.height * scale],
            origin: [vx.ceil() - vx + pad, vy.ceil() - vy + pad],
            cell: [f32::from(metrics.width), f32::from(metrics.height)],
            atlas: [f32::from(atlas.0.max(1)), f32::from(atlas.1.max(1))],
            underline: [
                f32::from(metrics.underline_y),
                f32::from(metrics.underline_thickness),
            ],
            strike: [
                f32::from(metrics.strike_y),
                f32::from(metrics.strike_thickness),
            ],
            srgb,
            blink_off: false,
        }
    }

    pub fn pack(&self) -> [u8; Self::SIZE] {
        let mut out = [0_u8; Self::SIZE];
        let floats = [
            self.viewport,
            self.origin,
            self.cell,
            self.atlas,
            self.underline,
            self.strike,
        ];
        for (i, value) in floats.iter().flatten().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        out[48..52].copy_from_slice(&u32::from(self.srgb).to_le_bytes());
        out[52..56].copy_from_slice(&u32::from(self.blink_off).to_le_bytes());
        out
    }
}

/// Which cell rows to (re)upload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CellUpload {
    #[default]
    None,
    Full,
    /// Row ranges (coalesced) whose instances changed.
    Rows(Vec<Range<usize>>),
}

/// The writes one `prepare` must perform.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UploadPlan {
    /// Recreate the atlas texture at this size (a new epoch, or a first sync).
    pub atlas_recreate: Option<(u16, u16)>,
    pub atlas_uploads: Vec<GlyphUpload>,
    pub cells: CellUpload,
    pub overlay: bool,
    pub globals: Option<Globals>,
}

impl UploadPlan {
    /// True when the frame needs no GPU writes at all.
    pub fn is_empty(&self) -> bool {
        self.atlas_recreate.is_none()
            && self.atlas_uploads.is_empty()
            && self.cells == CellUpload::None
            && !self.overlay
            && self.globals.is_none()
    }
}

/// What one GPU entry has already received.
#[derive(Clone, Debug, Default)]
pub struct SyncState {
    atlas_epoch: Option<u64>,
    cells_dims: Option<(usize, usize)>,
    cells_revision: u64,
    overlay_key: Option<u64>,
    globals: Option<Globals>,
}

impl SyncState {
    /// Works out the writes that bring this entry up to date with `shared`, taking the pending
    /// atlas uploads.
    pub fn plan(
        &mut self,
        shared: &mut SharedFrame,
        overlay_key: u64,
        globals: Globals,
    ) -> UploadPlan {
        let mut plan = UploadPlan::default();

        let atlas = &mut shared.atlas;
        if self.atlas_epoch != Some(atlas.epoch) {
            self.atlas_epoch = Some(atlas.epoch);
            plan.atlas_recreate = Some(atlas.size);
            if atlas.consumed {
                // Another entry took this epoch's uploads; start a fresh epoch instead.
                atlas.reset_requested = true;
            }
        }
        // Page eviction keeps the epoch: uploads into a reclaimed page come after the ones they
        // replace (push order), so the overwrites win on this entry's texture.
        if !atlas.reset_requested && !atlas.pending.is_empty() {
            plan.atlas_uploads = std::mem::take(&mut atlas.pending);
            atlas.consumed = true;
        }

        let frame = &shared.frame;
        if self.cells_dims != Some((frame.rows, frame.cols)) {
            self.cells_dims = Some((frame.rows, frame.cols));
            plan.cells = CellUpload::Full;
        } else if frame.revision > self.cells_revision {
            plan.cells = CellUpload::Rows(changed_rows(frame, self.cells_revision));
        }
        self.cells_revision = frame.revision;

        if self.overlay_key != Some(overlay_key) {
            self.overlay_key = Some(overlay_key);
            plan.overlay = true;
        }
        if self.globals != Some(globals) {
            self.globals = Some(globals);
            plan.globals = Some(globals);
        }
        plan
    }
}

/// Coalesced ranges of rows changed after revision `since`.
fn changed_rows(frame: &CellFrame, since: u64) -> Vec<Range<usize>> {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    for (row, &revision) in frame.row_revision.iter().enumerate() {
        if revision <= since {
            continue;
        }
        match ranges.last_mut() {
            Some(last) if last.end == row => last.end = row + 1,
            _ => ranges.push(row..row + 1),
        }
    }
    ranges
}

/// Overlay quads packed for upload, with a content key so unchanged overlays skip the write.
#[derive(Clone, Debug, Default)]
pub struct PackedOverlay {
    pub bytes: Vec<u8>,
    pub underlay: u32,
    pub top: u32,
    pub key: u64,
}

impl PackedOverlay {
    pub fn new(overlay: &Overlay) -> Self {
        let mut bytes = Vec::with_capacity(
            (overlay.underlay.len() + overlay.top.len()) * OverlayInstance::STRIDE,
        );
        for instance in overlay.underlay.iter().chain(&overlay.top) {
            instance.pack(&mut bytes);
        }
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Self {
            key: hasher.finish(),
            underlay: count_u32(overlay.underlay.len()),
            top: count_u32(overlay.top.len()),
            bytes,
        }
    }
}

fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// One terminal's frame as handed to iced: shared state plus this frame's overlay.
pub struct TerminalPrimitive {
    pub id: u64,
    /// Alive while the terminal exists; the pipeline frees resources once it is dead.
    pub token: Weak<()>,
    pub shared: Arc<Mutex<SharedFrame>>,
    pub overlay: PackedOverlay,
    /// The blinking text is in its off phase this frame.
    pub blink_off: bool,
}

impl std::fmt::Debug for TerminalPrimitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalPrimitive")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl shader::Primitive for TerminalPrimitive {
    type Pipeline = Pipeline;

    fn prepare(
        &self,
        pipeline: &mut Pipeline,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        bounds: &Rectangle,
        viewport: &Viewport,
    ) {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let scale = viewport.scale_factor();
        shared.observed_scale = Some(scale);
        let Some(metrics) = shared.metrics else {
            return;
        };
        let globals = Globals {
            blink_off: self.blink_off,
            ..Globals::new(
                *bounds,
                scale,
                &metrics,
                shared.padding,
                shared.atlas.size,
                pipeline.srgb,
            )
        };
        let Pipeline {
            terminals,
            bind_layout,
            sampler,
            ..
        } = pipeline;
        let gpu = terminals
            .entry(self.id)
            .or_insert_with(|| GpuTerminal::new(device, self.token.clone()));
        let plan = gpu.sync.plan(&mut shared, self.overlay.key, globals);
        if !plan.is_empty() {
            gpu.apply(
                &plan,
                &shared.frame,
                &self.overlay,
                GpuContext {
                    device,
                    queue,
                    bind_layout,
                    sampler,
                },
            );
        }
    }

    fn draw(&self, pipeline: &Pipeline, pass: &mut wgpu::RenderPass<'_>) -> bool {
        let Some(gpu) = pipeline.terminals.get(&self.id) else {
            return true;
        };
        let (Some(bind_group), Some(cells)) = (&gpu.bind_group, &gpu.cells.buffer) else {
            return true;
        };
        pass.set_bind_group(0, bind_group, &[]);
        let overlay = gpu.overlay.buffer.as_ref();
        let underlay_bytes = u64::from(gpu.underlay_count) * OverlayInstance::STRIDE as u64;
        if let Some(buffer) = overlay.filter(|_| gpu.underlay_count > 0) {
            pass.set_pipeline(&pipeline.overlay);
            pass.set_vertex_buffer(0, buffer.slice(..underlay_bytes));
            pass.draw(0..6, 0..gpu.underlay_count);
        }
        if gpu.cell_count > 0 {
            pass.set_vertex_buffer(0, cells.slice(..));
            for stage in [
                &pipeline.backgrounds,
                &pipeline.glyphs,
                &pipeline.decorations,
            ] {
                pass.set_pipeline(stage);
                pass.draw(0..6, 0..gpu.cell_count);
            }
        }
        if let Some(buffer) = overlay.filter(|_| gpu.top_count > 0) {
            let top_bytes = u64::from(gpu.top_count) * OverlayInstance::STRIDE as u64;
            pass.set_pipeline(&pipeline.overlay);
            pass.set_vertex_buffer(0, buffer.slice(underlay_bytes..underlay_bytes + top_bytes));
            pass.draw(0..6, 0..gpu.top_count);
        }
        true
    }
}

/// Device handles one `apply` needs.
struct GpuContext<'a> {
    device: &'a wgpu::Device,
    queue: &'a wgpu::Queue,
    bind_layout: &'a wgpu::BindGroupLayout,
    sampler: &'a wgpu::Sampler,
}

/// A vertex buffer that grows (by recreation) and never shrinks.
#[derive(Debug, Default)]
struct GrowBuffer {
    buffer: Option<wgpu::Buffer>,
    capacity: u64,
}

impl GrowBuffer {
    /// Makes room for `bytes`; true when the buffer was (re)created.
    fn ensure(&mut self, device: &wgpu::Device, label: &str, bytes: u64) -> bool {
        if self.buffer.is_some() && self.capacity >= bytes {
            return false;
        }
        let capacity = bytes.max(256).next_power_of_two();
        self.buffer = Some(device.create_buffer(&wgpu::BufferDescriptor {
            label: Some(label),
            size: capacity,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        }));
        self.capacity = capacity;
        true
    }
}

/// GPU resources of one terminal.
#[derive(Debug)]
struct GpuTerminal {
    token: Weak<()>,
    sync: SyncState,
    globals: wgpu::Buffer,
    atlas: Option<wgpu::Texture>,
    bind_group: Option<wgpu::BindGroup>,
    cells: GrowBuffer,
    cell_count: u32,
    overlay: GrowBuffer,
    underlay_count: u32,
    top_count: u32,
    scratch: Vec<u8>,
}

impl GpuTerminal {
    fn new(device: &wgpu::Device, token: Weak<()>) -> Self {
        Self {
            token,
            sync: SyncState::default(),
            globals: device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("transitus.terminal.globals"),
                size: Globals::SIZE as u64,
                usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            }),
            atlas: None,
            bind_group: None,
            cells: GrowBuffer::default(),
            cell_count: 0,
            overlay: GrowBuffer::default(),
            underlay_count: 0,
            top_count: 0,
            scratch: Vec::new(),
        }
    }

    fn apply(
        &mut self,
        plan: &UploadPlan,
        frame: &CellFrame,
        overlay: &PackedOverlay,
        gpu: GpuContext<'_>,
    ) {
        if let Some(globals) = plan.globals {
            gpu.queue.write_buffer(&self.globals, 0, &globals.pack());
        }
        if let Some((width, height)) = plan.atlas_recreate {
            self.recreate_atlas(&gpu, width, height);
        }
        if let Some(atlas) = &self.atlas {
            for upload in &plan.atlas_uploads {
                write_glyph(gpu.queue, atlas, upload);
            }
        }

        let stride = CellInstance::STRIDE as u64;
        let total = frame.cells.len();
        let recreated = self.cells.ensure(
            gpu.device,
            "transitus.terminal.cells",
            total as u64 * stride,
        );
        let rows: Vec<Range<usize>> = match (&plan.cells, recreated) {
            (_, true) | (CellUpload::Full, _) => std::iter::once(0..frame.rows).collect(),
            (CellUpload::Rows(rows), false) => rows.clone(),
            (CellUpload::None, false) => Vec::new(),
        };
        if let Some(buffer) = &self.cells.buffer {
            for range in rows {
                let cells = &frame.cells[range.start * frame.cols..range.end * frame.cols];
                self.scratch.clear();
                for cell in cells {
                    cell.pack(&mut self.scratch);
                }
                let offset = (range.start * frame.cols) as u64 * stride;
                gpu.queue.write_buffer(buffer, offset, &self.scratch);
            }
        }
        self.cell_count = count_u32(total);

        if plan.overlay {
            self.overlay.ensure(
                gpu.device,
                "transitus.terminal.overlay",
                overlay.bytes.len() as u64,
            );
            if let (Some(buffer), false) = (&self.overlay.buffer, overlay.bytes.is_empty()) {
                gpu.queue.write_buffer(buffer, 0, &overlay.bytes);
            }
            self.underlay_count = overlay.underlay;
            self.top_count = overlay.top;
        }
    }

    fn recreate_atlas(&mut self, gpu: &GpuContext<'_>, width: u16, height: u16) {
        let texture = gpu.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("transitus.terminal.atlas"),
            size: wgpu::Extent3d {
                width: u32::from(width.max(1)),
                height: u32::from(height.max(1)),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        self.bind_group = Some(gpu.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("transitus.terminal.bind_group"),
            layout: gpu.bind_layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: self.globals.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(gpu.sampler),
                },
            ],
        }));
        self.atlas = Some(texture);
    }
}

fn write_glyph(queue: &wgpu::Queue, atlas: &wgpu::Texture, upload: &GlyphUpload) {
    let (width, height) = (u32::from(upload.width), u32::from(upload.height));
    if width == 0 || height == 0 || upload.pixels.len() < (width * height * 4) as usize {
        return;
    }
    queue.write_texture(
        wgpu::TexelCopyTextureInfo {
            texture: atlas,
            mip_level: 0,
            origin: wgpu::Origin3d {
                x: u32::from(upload.x),
                y: u32::from(upload.y),
                z: 0,
            },
            aspect: wgpu::TextureAspect::All,
        },
        &upload.pixels,
        wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(width * 4),
            rows_per_image: Some(height),
        },
        wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
    );
}

/// Shared wgpu state for every terminal (one per iced renderer engine).
pub struct Pipeline {
    bind_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    backgrounds: wgpu::RenderPipeline,
    glyphs: wgpu::RenderPipeline,
    decorations: wgpu::RenderPipeline,
    overlay: wgpu::RenderPipeline,
    srgb: bool,
    terminals: HashMap<u64, GpuTerminal>,
}

/// Builds the render pipelines of one shader module, which differ in entry points and
/// vertex layout only.
struct PipelineBuilder<'a> {
    device: &'a wgpu::Device,
    layout: wgpu::PipelineLayout,
    module: wgpu::ShaderModule,
    format: wgpu::TextureFormat,
}

impl PipelineBuilder<'_> {
    fn build(
        &self,
        label: &str,
        vertex: &str,
        fragment: &str,
        buffers: &wgpu::VertexBufferLayout<'_>,
    ) -> wgpu::RenderPipeline {
        self.device
            .create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(label),
                layout: Some(&self.layout),
                vertex: wgpu::VertexState {
                    module: &self.module,
                    entry_point: Some(vertex),
                    buffers: std::slice::from_ref(buffers),
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                },
                fragment: Some(wgpu::FragmentState {
                    module: &self.module,
                    entry_point: Some(fragment),
                    targets: &[Some(wgpu::ColorTargetState {
                        format: self.format,
                        blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                }),
                primitive: wgpu::PrimitiveState {
                    topology: wgpu::PrimitiveTopology::TriangleList,
                    ..wgpu::PrimitiveState::default()
                },
                depth_stencil: None,
                multisample: wgpu::MultisampleState::default(),
                multiview: None,
                cache: None,
            })
    }
}

impl Pipeline {
    fn create_bind_layout(device: &wgpu::Device) -> wgpu::BindGroupLayout {
        device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("transitus.terminal.bind_layout"),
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
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        })
    }

    fn create_sampler(device: &wgpu::Device) -> wgpu::Sampler {
        device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("transitus.terminal.sampler"),
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            ..wgpu::SamplerDescriptor::default()
        })
    }
}

impl shader::Pipeline for Pipeline {
    fn new(device: &wgpu::Device, _queue: &wgpu::Queue, format: wgpu::TextureFormat) -> Self {
        let bind_layout = Self::create_bind_layout(device);
        let sampler = Self::create_sampler(device);
        let builder = PipelineBuilder {
            device,
            layout: device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
                label: Some("transitus.terminal.layout"),
                bind_group_layouts: &[&bind_layout],
                push_constant_ranges: &[],
            }),
            module: device.create_shader_module(wgpu::ShaderModuleDescriptor {
                label: Some("transitus.terminal.shader"),
                source: wgpu::ShaderSource::Wgsl(Cow::Borrowed(SHADER)),
            }),
            format,
        };
        let cell_attributes = wgpu::vertex_attr_array![
            0 => Uint16x2,
            1 => Uint16x2,
            2 => Uint16x2,
            3 => Sint16x2,
            4 => Unorm8x4,
            5 => Unorm8x4,
            6 => Uint32,
        ];
        let cell_layout = wgpu::VertexBufferLayout {
            array_stride: CellInstance::STRIDE as u64,
            step_mode: wgpu::VertexStepMode::Instance,
            attributes: &cell_attributes,
        };
        let overlay_attributes = wgpu::vertex_attr_array![
            0 => Float32x4,
            1 => Uint16x4,
            2 => Unorm8x4,
            3 => Uint32,
        ];
        let overlay_layout = wgpu::VertexBufferLayout {
            array_stride: OverlayInstance::STRIDE as u64,
            step_mode: wgpu::VertexStepMode::Instance,
            attributes: &overlay_attributes,
        };
        Self {
            backgrounds: builder.build(
                "transitus.terminal.backgrounds",
                "vs_background",
                "fs_solid",
                &cell_layout,
            ),
            glyphs: builder.build(
                "transitus.terminal.glyphs",
                "vs_glyph",
                "fs_glyph",
                &cell_layout,
            ),
            decorations: builder.build(
                "transitus.terminal.decorations",
                "vs_decoration",
                "fs_decoration",
                &cell_layout,
            ),
            overlay: builder.build(
                "transitus.terminal.overlay",
                "vs_overlay",
                "fs_overlay",
                &overlay_layout,
            ),
            bind_layout,
            sampler,
            srgb: format.is_srgb(),
            terminals: HashMap::new(),
        }
    }

    fn trim(&mut self) {
        self.terminals.retain(|_, gpu| gpu.token.strong_count() > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::super::frame::AtlasSync;
    use super::super::glyph_atlas::tests::test_metrics;
    use super::*;

    fn globals(frame_scale: f32) -> Globals {
        Globals::new(
            Rectangle::new(iced::Point::new(0.0, 0.0), iced::Size::new(100.0, 50.0)),
            frame_scale,
            &test_metrics(frame_scale),
            4,
            (512, 512),
            false,
        )
    }

    fn shared(rows: usize, cols: usize) -> SharedFrame {
        let mut shared = SharedFrame::default();
        shared.frame.rows = rows;
        shared.frame.cols = cols;
        shared.frame.row_revision = vec![1; rows];
        shared.frame.revision = 1;
        shared.atlas = AtlasSync {
            epoch: 3,
            size: (512, 512),
            pending: vec![GlyphUpload {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                pixels: vec![0; 4],
            }],
            ..AtlasSync::default()
        };
        shared
    }

    #[test]
    fn grid_origin_lands_on_whole_framebuffer_pixels_at_fractional_scales() {
        for scale in [1.0_f32, 1.25, 1.5, 1.75] {
            for x in [0.0_f32, 10.3, 221.7, 333.33] {
                let bounds =
                    Rectangle::new(iced::Point::new(x, x / 2.0), iced::Size::new(640.0, 400.0));
                let metrics = test_metrics(scale);
                let g = Globals::new(bounds, scale, &metrics, 5, (512, 512), false);
                // Framebuffer position of the grid origin and of every cell edge.
                for col in [0_u16, 1, 7, 80] {
                    let fb_x = bounds.x * scale + g.origin[0] + f32::from(col) * g.cell[0];
                    let fb_y = bounds.y * scale + g.origin[1] + f32::from(col) * g.cell[1];
                    assert!(
                        (fb_x - fb_x.round()).abs() < 1e-3,
                        "x {fb_x} at {scale} from {x}"
                    );
                    assert!(
                        (fb_y - fb_y.round()).abs() < 1e-3,
                        "y {fb_y} at {scale} from {x}"
                    );
                }
                assert!(g.origin[0] >= 5.0 && g.origin[0] < 6.0);
                assert_eq!(g.cell[0].fract(), 0.0);
            }
        }
    }

    #[test]
    fn globals_pack_into_the_uniform_layout() {
        let g = globals(1.0);
        let bytes = g.pack();
        assert_eq!(&bytes[..4], &100.0_f32.to_le_bytes());
        assert_eq!(&bytes[8..12], &4.0_f32.to_le_bytes());
        assert_eq!(&bytes[48..52], &0_u32.to_le_bytes());
    }

    #[test]
    fn first_sync_uploads_everything_then_a_static_frame_uploads_nothing() {
        let mut shared = shared(3, 4);
        let mut sync = SyncState::default();

        let first = sync.plan(&mut shared, 7, globals(1.0));
        assert_eq!(first.atlas_recreate, Some((512, 512)));
        assert_eq!(first.atlas_uploads.len(), 1);
        assert_eq!(first.cells, CellUpload::Full);
        assert!(first.overlay && first.globals.is_some());

        let again = sync.plan(&mut shared, 7, globals(1.0));
        assert!(again.is_empty(), "static frame: {again:?}");
    }

    #[test]
    fn only_changed_rows_overlay_and_uniforms_are_planned() {
        let mut shared = shared(5, 4);
        let mut sync = SyncState::default();
        sync.plan(&mut shared, 1, globals(1.0));

        shared.frame.revision = 2;
        shared.frame.row_revision = vec![1, 2, 2, 1, 2];
        let rows = sync.plan(&mut shared, 1, globals(1.0));
        assert_eq!(rows.cells, CellUpload::Rows(vec![1..3, 4..5]));
        assert!(!rows.overlay && rows.globals.is_none() && rows.atlas_recreate.is_none());

        let cursor_moved = sync.plan(&mut shared, 2, globals(1.0));
        assert!(cursor_moved.overlay);
        assert_eq!(cursor_moved.cells, CellUpload::None);

        let rescaled = sync.plan(&mut shared, 2, globals(1.5));
        assert!(rescaled.globals.is_some());
        assert_eq!(rescaled.cells, CellUpload::None);
    }

    #[test]
    fn a_new_atlas_epoch_recreates_the_texture_and_resize_uploads_all_cells() {
        let mut shared = shared(2, 2);
        let mut sync = SyncState::default();
        sync.plan(&mut shared, 1, globals(1.0));

        shared.atlas = AtlasSync {
            epoch: 4,
            size: (1024, 1024),
            ..AtlasSync::default()
        };
        shared.frame.rows = 3;
        shared.frame.row_revision = vec![2; 3];
        shared.frame.revision = 2;
        let plan = sync.plan(&mut shared, 1, globals(1.0));
        assert_eq!(plan.atlas_recreate, Some((1024, 1024)));
        assert_eq!(plan.cells, CellUpload::Full);
    }

    #[test]
    fn a_second_consumer_asks_for_an_atlas_reset_instead_of_rendering_stale_glyphs() {
        let mut shared = shared(1, 2);
        let mut first = SyncState::default();
        first.plan(&mut shared, 1, globals(1.0));
        assert!(shared.atlas.consumed);

        let mut late = SyncState::default();
        let plan = late.plan(&mut shared, 1, globals(1.0));
        assert!(shared.atlas.reset_requested);
        assert!(plan.atlas_uploads.is_empty());
    }

    #[test]
    fn an_eviction_keeps_the_texture_and_a_late_consumer_still_resets() {
        use transitus_term::grid::Grapheme;

        use super::super::glyph_atlas::tests::{InkRasterizer, SimTexture};
        use super::super::glyph_atlas::{AtlasSlot, GlyphAtlas, GlyphStyle};

        fn build(
            atlas: &mut GlyphAtlas,
            chars: std::ops::RangeInclusive<char>,
        ) -> Vec<(char, AtlasSlot)> {
            atlas.begin_build();
            chars
                .map(|c| {
                    let slot = atlas
                        .glyph(
                            Grapheme::Char(c),
                            GlyphStyle::default(),
                            &mut InkRasterizer,
                            &test_metrics(1.0),
                        )
                        .expect("fits");
                    (c, slot)
                })
                .collect()
        }

        // Four 32x32 pages of three glyphs; the second build evicts two of them.
        let mut atlas = GlyphAtlas::with_limits(64, 64, 32);
        let mut texture = SimTexture::new(64);
        let mut shared = shared(1, 2);
        shared.atlas = AtlasSync::default();
        let mut first = SyncState::default();

        let survivors = build(&mut atlas, 'A'..='L').split_off(9);
        shared.atlas.absorb(&mut atlas);
        let plan = first.plan(&mut shared, 1, globals(1.0));
        assert_eq!(plan.atlas_recreate, Some((64, 64)));
        texture.apply(&plan.atlas_uploads);

        let evicting = build(&mut atlas, 'M'..='R');
        assert_eq!(atlas.evictions(), 2);
        shared.atlas.absorb(&mut atlas);
        let plan = first.plan(&mut shared, 1, globals(1.0));
        assert_eq!(plan.atlas_recreate, None, "same epoch, same texture");
        assert_eq!(plan.atlas_uploads.len(), 6);
        texture.apply(&plan.atlas_uploads);
        for (c, slot) in survivors.iter().chain(&evicting) {
            let ink = InkRasterizer::ink(&c.to_string(), GlyphStyle::default());
            assert!(texture.holds(slot, ink), "{c} reads its own texels");
        }

        let mut late = SyncState::default();
        let plan = late.plan(&mut shared, 1, globals(1.0));
        assert!(shared.atlas.reset_requested);
        assert!(plan.atlas_uploads.is_empty());
    }

    #[test]
    fn the_blink_phase_hides_only_the_glyph_stage() {
        // Backgrounds, underline and strike stay in the off phase, as in xterm.
        let source = include_str!("shader.wgsl");
        let stage = |name: &str| {
            let start = source.find(&format!("fn {name}(")).expect("stage");
            let end = source[start..].find("\n}\n").expect("end") + start;
            &source[start..end]
        };
        assert!(stage("vs_glyph").contains("globals.blink_off"));
        for other in ["vs_background", "vs_decoration", "fs_decoration"] {
            assert!(!stage(other).contains("blink_off"), "{other}");
        }
        assert!(source.contains("const BLINK: u32 = 32u;"));
        assert_eq!(CellInstance::BLINK, 32);
    }

    #[test]
    fn packed_overlay_key_tracks_content() {
        let a = Overlay {
            underlay: vec![],
            top: vec![OverlayInstance::solid(0.0, 0.0, 1.0, 1.0, [1; 4])],
        };
        let mut b = a.clone();
        assert_eq!(PackedOverlay::new(&a).key, PackedOverlay::new(&b).key);
        b.top[0].rect[0] = 1.0;
        assert_ne!(PackedOverlay::new(&a).key, PackedOverlay::new(&b).key);
        assert_eq!(PackedOverlay::new(&a).bytes.len(), OverlayInstance::STRIDE);
    }
}
