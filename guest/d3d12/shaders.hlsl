// The shaders of the tests. shaders.sh makes shaders.h of them.
cbuffer C : register(b0) { float4 tint; uint steps; };

struct Vertex {
  float2 place : POSITION;
  float4 color : COLOR3;
  uint id : SV_VertexID;
};
struct Point {
  float4 place : SV_Position;
  float2 a : A; // shares a register with the next
  float2 b : B;
  nointerpolation uint last : LAST;
};
Point vertex(Vertex v) {
  Point p;
  p.place = float4(v.place, 0.5, 1);
  p.a = v.color.xy;
  p.b = v.color.zw;
  p.last = v.id;
  return p;
}
float4 pixel(Point p, bool front : SV_IsFrontFace) : SV_Target {
  return float4(p.a, p.b) * tint * (front ? 1 : 0.5) + p.last * 0.25;
}

struct Patch {
  float4 tint : TINT;
  float edge[3] : SV_TessFactor;
  float inside : SV_InsideTessFactor;
};
Patch patch_constants(InputPatch<Point, 3> p) {
  Patch c;
  c.edge[0] = c.edge[1] = c.edge[2] = c.inside = steps;
  c.tint = tint;
  return c;
}
[domain("tri")] [partitioning("integer")] [outputtopology("triangle_cw")] [outputcontrolpoints(3)] [patchconstantfunc("patch_constants")]
Point hull(InputPatch<Point, 3> p, uint i : SV_OutputControlPointID) { return p[i]; }

[domain("tri")]
Point domains(Patch c, float3 at : SV_DomainLocation, const OutputPatch<Point, 3> p) {
  Point o = p[0];
  o.place = p[0].place * at.x + p[1].place * at.y + p[2].place * at.z;
  o.a = p[0].a * at.x + p[1].a * at.y + p[2].a * at.z;
  o.b = p[0].b * at.x + p[1].b * at.y + p[2].b * at.z;
  return o;
}

[maxvertexcount(3)]
void geometry(triangle Point p[3], inout TriangleStream<Point> s) {
  [unroll] for (int i = 0; i < 3; i++) s.Append(p[i]);
}

RWByteAddressBuffer written : register(u0);
[numthreads(4, 1, 1)]
void compute(uint3 i : SV_DispatchThreadID) { written.Store(i.x * 4, i.x * steps); }

// Sixteen squares, one for each instance.
struct Square {
  float4 place : SV_Position;
  float2 at : AT;
  nointerpolation uint which : WHICH;
};
Square squares(uint v : SV_VertexID, uint i : SV_InstanceID) {
  float2 corner = float2(v == 1 || v == 2 || v == 4, v == 2 || v == 4 || v == 5);
  Square s;
  s.place = float4((float2(i % 4, i / 4) + corner) * float2(0.5, -0.5) + float2(-1, 1), 0.5, 1);
  s.at = corner;
  s.which = i;
  return s;
}

Texture1D<float4> one_line : register(t0, space1);
Texture1DArray<float4> lines : register(t1, space1);
Texture2D<float4> flat : register(t2, space1);
Texture2DArray<float4> slices : register(t3, space1);
Texture3D<float4> volume : register(t4, space1);
TextureCube<float4> faces : register(t5, space1);
TextureCubeArray<float4> faces_array : register(t6, space1);
Buffer<float4> typed : register(t7, space1);
StructuredBuffer<float4> structured : register(t8, space1);
ByteAddressBuffer raw : register(t9, space1);
Texture2D<float4> nothing : register(t10, space1);
Texture2D<float4> swizzled : register(t11, space1);
StructuredBuffer<float4> from_root : register(t20);
SamplerState repeats : register(s0);
SamplerState has_border : register(s1);
cbuffer Tint : register(b1) { float4 square_tint; };
cbuffer More : register(b2) { float4 more; };
cbuffer Numbers : register(b3) { uint four, three; };

float4 views(Square s) : SV_Target {
  float4 c = float4(1, 0, 1, 1);
  float3 direction = float3(s.at * 1.5 - 0.75, 1);
  uint i = uint(s.at.x * 8) + 8 * uint(s.at.y * 4);
  switch (s.which) {
  case 0: c = one_line.Sample(repeats, s.at.x); break;
  case 1: c = lines.SampleLevel(repeats, float2(s.at.x, uint(s.at.y * 3)), 0); break;
  case 2: c = flat.SampleLevel(repeats, s.at * three, 0); break;
  case 3: c = flat.SampleLevel(repeats, s.at, 1); break;
  case 4: c = slices.SampleLevel(repeats, float3(s.at, four), 0); break;
  case 5: c = slices.SampleLevel(has_border, float3(s.at * 1.5 - 0.25, 1), 1); break;
  case 6: c = volume.SampleLevel(repeats, float3(s.at, 0.6), 0); break;
  case 7: c = volume.Load(int4(int2(s.at * 8), 1, 1)); break;
  case 8: c = faces.SampleLevel(repeats, direction, 0); break;
  case 9: c = faces_array.SampleLevel(repeats, float4(direction.zxy, 1), 0); break;
  case 10: c = typed[i]; break;
  case 11: c = structured[i / 4]; break;
  case 12: c = float4(raw.Load(i * 4) >> 8 & 255, raw.Load(i * 4) & 255, 0, 255) / 255; break;
  case 13: c = nothing.SampleLevel(repeats, s.at, 0) + float4(0, 0.25, 0, 1); break;
  case 14: c = swizzled.Sample(repeats, s.at * 0.5); break;
  case 15: c = from_root[i / 4]; break;
  }
  return c * square_tint + more;
}

// A program may name one cube of an image as a cube or as an array of one, and read it as the other.
TextureCube<float4> single_6 : register(t0, space2); // the image has 6 slices
TextureCube<float4> single_6_array : register(t1, space2);
TextureCube<float4> single_12 : register(t2, space2);
TextureCube<float4> single_12_array : register(t3, space2);
TextureCubeArray<float4> arrayed_6 : register(t0, space3);
TextureCubeArray<float4> arrayed_6_array : register(t1, space3);
TextureCubeArray<float4> arrayed_12 : register(t2, space3);
TextureCubeArray<float4> arrayed_12_array : register(t3, space3);
float4 cubes(Square s) : SV_Target {
  float3 d = float3(s.at * 1.5 - 0.75, 1);
  if (s.which & 8) d = -d.zxy;
  float4 c = float4(1, 0, 1, 1);
  switch (s.which & 7) {
  case 0: c = single_6.SampleLevel(repeats, d, 0); break;
  case 1: c = single_6_array.SampleLevel(repeats, d, 0); break;
  case 2: c = single_12.SampleLevel(repeats, d, 0); break;
  case 3: c = single_12_array.SampleLevel(repeats, d, 0); break;
  case 4: c = arrayed_6.SampleLevel(repeats, float4(d, 0), 0); break;
  case 5: c = arrayed_6_array.SampleLevel(repeats, float4(d, 0), 0); break;
  case 6: c = arrayed_12.SampleLevel(repeats, float4(d, 0), 0); break;
  case 7: c = arrayed_12_array.SampleLevel(repeats, float4(d, 0), 0); break;
  }
  return c;
}

// One shader writes to everything that can be written to, and another makes a picture of it.
RWTexture2DArray<float4> to_slices : register(u0, space1);
RWTexture3D<uint> to_volume : register(u1, space1);
RWBuffer<float4> to_typed : register(u2, space1);
RWStructuredBuffer<float4> to_structured : register(u3, space1); // has a counter
RWTexture2D<float4> to_picture : register(u4, space1);
RWByteAddressBuffer to_raw : register(u5, space1);
Texture2DArray<float4> written_slices : register(t0, space4);
Buffer<float4> written_typed : register(t1, space4);
ByteAddressBuffer counter : register(t2, space4);

[numthreads(4, 4, 4)]
void writes(uint3 i : SV_DispatchThreadID) { // 16 by 16 by 4
  uint n = i.y * 16 + i.x;
  to_volume[i] = i.x * 16 | i.y << 12 | i.z << 22;
  if (i.z < 2) to_slices[i] = float4(i.xy / 16.0, i.z, 1) * square_tint;
  if (i.z == 2) to_typed[n] = float4(i.yx / 16.0, 0.5, 1);
  if (i.z == 3) to_structured[n] = float4(i.x / 16.0, more.y, i.y / 16.0, 1);
  if (i.z == 3 && i.x < four) to_structured.IncrementCounter();
  if (i.z == 0 && i.x >= three) written.Store(n * 4, 0xff000000 | n * 0x10101);
}

float4 color(uint c) { return float4(c & 255, c >> 8 & 255, c >> 16 & 255, c >> 24) / 255; }
[numthreads(8, 8, 1)]
void gathers(uint3 i : SV_DispatchThreadID) { // 64 by 64
  uint2 at = i.xy % 16;
  uint n = at.y * 16 + at.x;
  float4 c = float4(1, 0, 1, 1);
  switch (i.y / 16 * 4 + i.x / 16) {
  case 0: c = written_slices[uint3(at, 1)]; break;
  case 1: c = written_slices[uint3(at, 2)]; break;
  case 2: c = written_slices[uint3(at, 3)]; break; // cleared in a part
  case 3: c = color(to_volume[uint3(at, 0)]); break;
  case 4: c = color(to_volume[uint3(at, 3)]); break;
  case 5: c = written_typed[n]; break;
  case 6: c = to_structured[n]; break;
  case 7: c = counter.Load(0) / 128.0; break;
  case 8: c = color(written.Load(n * 4)); break; // a part is as it was cleared
  case 9: c = color(to_raw.Load(n * 4)); break;
  case 10: c = from_root[at.y / 4]; break;
  case 11: c = square_tint; break;
  case 12: c = more; break;
  case 13: c = float4(four, three, 8, 16) / 16; break;
  case 14: written_slices.GetDimensions(c.x, c.y, c.z); c /= 32; break;
  case 15: c = float4(at, i.xy) / 64; break;
  }
  to_picture[i.xy] = c;
}

// Sixteen large triangles that lie across each other at different slopes.
struct Slope {
  float4 place : SV_Position;
  nointerpolation float4 color : COLOR;
};
Slope slopes(uint v : SV_VertexID, uint i : SV_InstanceID) {
  float a = i * 0.7, turn = v * 2.1;
  Slope s;
  s.place = float4(cos(a) * 0.4 + cos(a + turn) * 0.9, sin(a) * 0.4 + sin(a + turn) * 0.9, 0.5 + 0.03 * ((i * 5) % 16) - 0.25 + 0.15 * cos(turn + i), 1);
  s.color = float4(i % 4, i / 4, (i * 7) % 5, 3) / 3;
  return s;
}
float4 colored(Slope s) : SV_Target { return s.color; }

Texture2D<float> depth_plane : register(t0, space5);
Texture2D<uint2> stencil_plane : register(t1, space5);
Texture2DArray<float> depths : register(t2, space5);
// Over the right half, and the lower one of it shows an image with slices.
float4 whole(uint v : SV_VertexID) : SV_Position { return float4(v == 1 ? 3 : -1, v == 2 ? -3 : 1, 0.45, 1); }
float4 sees_depth(float4 place : SV_Position) : SV_Target {
  int2 at = int2(place.xy);
  if (at.y < 32) return float4(depth_plane.Load(int3(at * 2 % 64, 0)), stencil_plane.Load(int3(at * 2 % 64, 0)).g / 16.0, 0, 1);
  return float4(depths.Load(int4(at % 32, 0, 0)), depths.Load(int4(at % 32, 1, 0)), depths.Load(int4(at % 32, 2, 0)), 1);
}

struct Corner {
  float2 place : PLACE;
  float4 color : COLOR;
  float3 where_and_size : EACH;    // one for each instance
  float4 tint : TINT;              // one for two
  uint id : SV_VertexID;
  uint instance : SV_InstanceID;
};
struct Mixed {
  float4 place : SV_Position;
  float4 color : COLOR;
};
Mixed corners(Corner c) {
  Mixed m;
  m.place = float4(c.place * c.where_and_size.z + c.where_and_size.xy, 0.5, 1);
  m.color = c.color * c.tint + float4(c.id % 3, c.instance, c.id % 2, 0) * 0.125;
  return m;
}
float4 mixed(Mixed m) : SV_Target { return m.color; }
