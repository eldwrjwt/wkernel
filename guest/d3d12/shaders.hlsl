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
