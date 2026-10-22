// Terminal grid shader: cell backgrounds, glyphs, decorations and overlay quads.
//
// Positions are physical pixels inside the render pass viewport (the widget bounds). The
// grid origin in `globals.origin` already includes the shift that puts cell edges on whole
// framebuffer pixels, and glyph quads are integer-sized, so atlas texels map 1:1 to pixels.
// Colors arrive as straight sRGB-encoded RGBA and leave premultiplied (linearized first when
// the target format is sRGB), matching iced's premultiplied blending.

struct Globals {
    viewport: vec2<f32>,
    origin: vec2<f32>,
    cell: vec2<f32>,
    atlas: vec2<f32>,
    underline: vec2<f32>,
    strike: vec2<f32>,
    srgb: u32,
    // Non-zero in the off phase of blinking text: BLINK glyphs are skipped.
    blink_off: u32,
    pad1: u32,
    pad2: u32,
}

@group(0) @binding(0) var<uniform> globals: Globals;
@group(0) @binding(1) var atlas_texture: texture_2d<f32>;
@group(0) @binding(2) var atlas_sampler: sampler;

// Cell flags (frame.rs `CellInstance`).
const WIDE: u32 = 1u;
const COLOR_GLYPH: u32 = 2u;
const UNDERLINE: u32 = 4u;
const STRIKE: u32 = 8u;
const LINK: u32 = 16u;
const BLINK: u32 = 32u;

// Overlay kinds (overlay.rs `OverlayInstance`).
const KIND_MASK: u32 = 1u;
const KIND_COLOR: u32 = 2u;
const KIND_FILL: u32 = 3u;

struct VertexOutput {
    @builtin(position) position: vec4<f32>,
    @location(0) color: vec4<f32>,
    @location(1) uv: vec2<f32>,
    @location(2) local: vec2<f32>,
    @location(3) @interpolate(flat) flags: u32,
}

struct CellInput {
    @builtin(vertex_index) vertex: u32,
    @location(0) position: vec2<u32>,
    @location(1) glyph_origin: vec2<u32>,
    @location(2) glyph_size: vec2<u32>,
    @location(3) glyph_offset: vec2<i32>,
    @location(4) fg: vec4<f32>,
    @location(5) bg: vec4<f32>,
    @location(6) flags: u32,
}

struct OverlayInput {
    @builtin(vertex_index) vertex: u32,
    @location(0) rect: vec4<f32>,
    @location(1) glyph: vec4<u32>,
    @location(2) color: vec4<f32>,
    @location(3) kind: u32,
}

// Two triangles: (0,0) (1,0) (0,1) and (0,1) (1,0) (1,1).
fn corner(index: u32) -> vec2<f32> {
    let x = select(0.0, 1.0, index == 1u || index == 4u || index == 5u);
    let y = select(0.0, 1.0, index == 2u || index == 3u || index == 5u);
    return vec2<f32>(x, y);
}

fn clip(pixel: vec2<f32>) -> vec4<f32> {
    let ndc = pixel / globals.viewport * 2.0 - 1.0;
    return vec4<f32>(ndc.x, -ndc.y, 0.0, 1.0);
}

fn to_target(rgb: vec3<f32>) -> vec3<f32> {
    if globals.srgb == 0u {
        return rgb;
    }
    let low = rgb / 12.92;
    let high = pow((rgb + 0.055) / 1.055, vec3<f32>(2.4));
    return select(high, low, rgb <= vec3<f32>(0.04045));
}

fn premultiply(color: vec4<f32>) -> vec4<f32> {
    return vec4<f32>(to_target(color.rgb) * color.a, color.a);
}

fn tinted(color: vec4<f32>, coverage: f32) -> vec4<f32> {
    let a = color.a * coverage;
    return vec4<f32>(to_target(color.rgb) * a, a);
}

fn empty(input_color: vec4<f32>, flags: u32) -> VertexOutput {
    var out: VertexOutput;
    // All six vertices collapse to one point outside the clip volume: nothing is rasterized.
    out.position = vec4<f32>(-2.0, -2.0, 0.0, 1.0);
    out.color = input_color;
    out.uv = vec2<f32>(0.0, 0.0);
    out.local = vec2<f32>(0.0, 0.0);
    out.flags = flags;
    return out;
}

fn cell_origin(input: CellInput) -> vec2<f32> {
    return globals.origin + vec2<f32>(input.position) * globals.cell;
}

@vertex
fn vs_background(input: CellInput) -> VertexOutput {
    if input.bg.a == 0.0 {
        return empty(input.bg, input.flags);
    }
    var out = empty(input.bg, input.flags);
    out.position = clip(cell_origin(input) + corner(input.vertex) * globals.cell);
    return out;
}

@fragment
fn fs_solid(input: VertexOutput) -> @location(0) vec4<f32> {
    return premultiply(input.color);
}

@vertex
fn vs_glyph(input: CellInput) -> VertexOutput {
    if input.glyph_size.x == 0u || input.glyph_size.y == 0u {
        return empty(input.fg, input.flags);
    }
    if globals.blink_off != 0u && (input.flags & BLINK) != 0u {
        return empty(input.fg, input.flags);
    }
    let size = vec2<f32>(input.glyph_size);
    let c = corner(input.vertex);
    var out = empty(input.fg, input.flags);
    out.position = clip(cell_origin(input) + vec2<f32>(input.glyph_offset) + c * size);
    out.uv = (vec2<f32>(input.glyph_origin) + c * size) / globals.atlas;
    return out;
}

@fragment
fn fs_glyph(input: VertexOutput) -> @location(0) vec4<f32> {
    let texel = textureSample(atlas_texture, atlas_sampler, input.uv);
    if (input.flags & COLOR_GLYPH) != 0u {
        return premultiply(texel);
    }
    return tinted(input.color, texel.a);
}

@vertex
fn vs_decoration(input: CellInput) -> VertexOutput {
    if (input.flags & (UNDERLINE | STRIKE | LINK)) == 0u {
        return empty(input.fg, input.flags);
    }
    let cells = select(1.0, 2.0, (input.flags & WIDE) != 0u);
    let size = globals.cell * vec2<f32>(cells, 1.0);
    let c = corner(input.vertex);
    var out = empty(input.fg, input.flags);
    out.position = clip(cell_origin(input) + c * size);
    out.local = c * size;
    return out;
}

@fragment
fn fs_decoration(input: VertexOutput) -> @location(0) vec4<f32> {
    let x = floor(input.local.x);
    let y = floor(input.local.y);
    let in_underline = y >= globals.underline.x && y < globals.underline.x + globals.underline.y;
    let in_strike = y >= globals.strike.x && y < globals.strike.x + globals.strike.y;
    var hit = ((input.flags & UNDERLINE) != 0u && in_underline)
        || ((input.flags & STRIKE) != 0u && in_strike);
    if (input.flags & LINK) != 0u && in_underline {
        // Dotted: dashes and gaps twice the line thickness.
        let dash = max(globals.underline.y, 1.0) * 2.0;
        hit = hit || fract(x / (dash * 2.0)) < 0.5;
    }
    if !hit {
        discard;
    }
    return premultiply(input.color);
}

@vertex
fn vs_overlay(input: OverlayInput) -> VertexOutput {
    let c = corner(input.vertex);
    var out = empty(input.color, input.kind);
    if input.kind == KIND_FILL {
        out.position = vec4<f32>(c.x * 2.0 - 1.0, 1.0 - c.y * 2.0, 0.0, 1.0);
        return out;
    }
    out.position = clip(globals.origin + input.rect.xy + c * input.rect.zw);
    out.uv = (vec2<f32>(input.glyph.xy) + c * vec2<f32>(input.glyph.zw)) / globals.atlas;
    return out;
}

@fragment
fn fs_overlay(input: VertexOutput) -> @location(0) vec4<f32> {
    let texel = textureSample(atlas_texture, atlas_sampler, input.uv);
    if input.flags == KIND_MASK {
        return tinted(input.color, texel.a);
    }
    if input.flags == KIND_COLOR {
        return premultiply(texel);
    }
    return premultiply(input.color);
}
