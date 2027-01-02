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
