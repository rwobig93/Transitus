// One textured quad per draw: the remote framebuffer, then the pointer shape.

struct Quad {
    // Normalized device coordinates: left, top, right, bottom.
    rect: vec4<f32>,
    // x: 1.0 draws the texture opaque (the desktop), 0.0 uses its alpha (the pointer).
    opaque: vec4<f32>,
};

@group(0) @binding(0) var<uniform> quad: Quad;
@group(0) @binding(1) var image: texture_2d<f32>;
@group(1) @binding(0) var image_sampler: sampler;

struct VertexOutput {
    @builtin(position) position: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) index: u32) -> VertexOutput {
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0.0, 0.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(0.0, 1.0),
        vec2<f32>(0.0, 1.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(1.0, 1.0),
    );
    let corner = corners[index];
    var out: VertexOutput;
    out.position = vec4<f32>(
        mix(quad.rect.x, quad.rect.z, corner.x),
        mix(quad.rect.y, quad.rect.w, corner.y),
        0.0,
        1.0,
    );
    out.uv = corner;
    return out;
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    let color = textureSample(image, image_sampler, in.uv);
    let alpha = max(color.a, quad.opaque.x);
    // Premultiplied output; sRGB textures sample linear values, so this is in linear space.
    return vec4<f32>(color.rgb * alpha, alpha);
}
