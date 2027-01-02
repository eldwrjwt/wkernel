// The names of the functions in the tables, for a log of what programs ask and is not written yet.
#pragma once
#include <atomic>
#include <string_view>
#include <utility>

constexpr const char *DEVICE_NAMES[] = {
    "CheckFormatSupport", "CheckMultisampleQualityLevels", "GetMipPacking", "CalcPrivateElementLayoutSize", "CreateElementLayout",
    "DestroyElementLayout", "CalcPrivateBlendStateSize", "CreateBlendState", "DestroyBlendState", "CalcPrivateDepthStencilStateSize",
    "CreateDepthStencilState", "DestroyDepthStencilState", "CalcPrivateRasterizerStateSize", "CreateRasterizerState",
    "DestroyRasterizerState", "CalcPrivateShaderSize", "CreateVertexShader", "CreatePixelShader", "CreateGeometryShader",
    "CreateComputeShader", "CalcPrivateGeometryShaderWithStreamOutput", "CreateGeometryShaderWithStreamOutput",
    "CalcPrivateTessellationShaderSize", "CreateHullShader", "CreateDomainShader", "DestroyShader", "CalcPrivateCommandQueueSize",
    "CreateCommandQueue", "DestroyCommandQueue", "CalcPrivateCommandPoolSize", "CreateCommandPool", "DestroyCommandPool",
    "ResetCommandPool", "CalcPrivatePipelineStateSize", "CreatePipelineState", "DestroyPipelineState", "CalcPrivateCommandListSize",
    "CreateCommandList", "DestroyCommandList", "CalcPrivateFenceSize", "CreateFence", "DestroyFence", "CalcPrivateDescriptorHeapSize",
    "CreateDescriptorHeap", "DestroyDescriptorHeap", "GetDescriptorSizeInBytes", "GetCPUDescriptorHandleForHeapStart",
    "GetGPUDescriptorHandleForHeapStart", "CreateShaderResourceView", "CreateConstantBufferView", "CreateSampler",
    "CreateUnorderedAccessView", "CreateRenderTargetView", "CreateDepthStencilView", "CalcPrivateRootSignatureSize", "CreateRootSignature",
    "DestroyRootSignature", "MapHeap", "UnmapHeap", "CalcPrivateHeapAndResourceSizes", "CreateHeapAndResource", "DestroyHeapAndResource",
    "MakeResident", "Evict", "CalcPrivateOpenedHeapAndResourceSizes", "OpenHeapAndResource", "CopyDescriptors", "CopyDescriptorsSimple",
    "CalcPrivateQueryHeapSize", "CreateQueryHeap", "DestroyQueryHeap", "CalcPrivateCommandSignatureSize", "CreateCommandSignature",
    "DestroyCommandSignature", "CheckResourceVirtualAddress", "CheckResourceAllocationInfo", "CheckSubresourceInfo",
    "CheckExistingResourceAllocationInfo", "OfferResources", "ReclaimResources", "GetImplicitPhysicalAdapterMask",
    "GetPresentPrivateDriverDataSize", "QueryNodeMap", "RetrieveShaderComment", "CheckResourceAllocationHandle",
    "CalcPrivatePipelineLibrarySize", "CreatePipelineLibrary", "DestroyPipelineLibrary", "AddPipelineStateToLibrary",
    "CalcSerializedLibrarySize", "SerializeLibrary", "GetDebugAllocationInfo", "CalcPrivateCommandRecorderSize", "CreateCommandRecorder",
    "DestroyCommandRecorder", "CommandRecorderSetCommandPoolAsTarget", "CalcPrivateSchedulingGroupSize", "CreateSchedulingGroup",
    "DestroySchedulingGroup", "EnumerateMetaCommands", "EnumerateMetaCommandParameters", "CalcPrivateMetaCommandSize", "CreateMetaCommand",
    "DestroyMetaCommand", "GetMetaCommandRequiredParameterInfo", "CalcPrivateStateObjectSize", "CreateStateObject", "DestroyStateObject",
    "GetRaytracingAccelerationStructurePrebuildInfo", "CheckDriverMatchingIdentifier", "GetShaderIdentifier", "GetShaderStackSize",
    "GetPipelineStackSize", "SetPipelineStackSize", "SetBackgroundProcessingMode", "CalcPrivateAddToStateObjectSize", "AddToStateObject",
    "CreateSamplerFeedbackUnorderedAccessView", "CreateAmplificationShader", "CreateMeshShader", "CalcPrivateMeshShaderSize",
    "ImplicitShaderCacheControl", "GetProgramIdentifier", "GetWorkGraphMemoryRequirements"};
constexpr const char *LIST_NAMES[] = {
    "Close", "Reset", "DrawInstanced", "DrawIndexedInstanced", "Dispatch", "ClearUavUint", "ClearUavFloat", "ClearRenderTargetView",
    "ClearDepthStencilView", "DiscardResource", "CopyTextureRegion", "ResourceCopy", "CopyTiles", "CopyBufferRegion", "ResolveSubresource",
    "ExecuteBundle", "ExecuteIndirect", "ResourceBarrier", "Blt", "Present", "BeginQuery", "EndQuery", "ResolveQueryData", "SetPredication",
    "IaSetTopology", "RsSetViewports", "RsSetScissorRects", "OmSetBlendFactor", "OmSetStencilRef", "SetPipelineState", "SetDescriptorHeaps",
    "SetComputeRootSignature", "SetGraphicsRootSignature", "SetComputeRootDescriptorTable", "SetGraphicsRootDescriptorTable",
    "SetComputeRoot32BitConstant", "SetGraphicsRoot32BitConstant", "SetComputeRoot32BitConstants", "SetGraphicsRoot32BitConstants",
    "SetComputeRootCbv", "SetGraphicsRootCbv", "SetComputeRootSrv", "SetGraphicsRootSrv", "SetComputeRootUav", "SetGraphicsRootUav",
    "IASetIndexBuffer", "IASetVertexBuffers", "SOSetTargets", "OMSetRenderTargets", "SetMarker", "ClearRootArguments",
    "AtomicCopyBufferRegion", "OMSetDepthBounds", "SetSamplePositions", "ResolveSubresourceRegion", "SetProtectedResourceSession",
    "WriteBufferImmediate", "SetViewInstanceMask", "InitializeMetaCommand", "ExecuteMetaCommand", "BuildRtas", "EmitRtas", "CopyRtas",
    "SetPipelineState1", "DispatchRays", "RSSetShadingRate", "RSSetShadingRateImage", "DispatchMesh", "Barrier", "OmSetAlphaBlendFactor",
    "OmSetFrontAndBackStencilRef", "RSSetDepthBias", "IASetIndexBufferStripCutValue", "SetProgram", "DispatchGraph"};
// Only the first is known.
constexpr const char *QUEUE_NAMES[] = {"ExecuteCommandLists", "function 1 of queues", "function 2 of queues", "function 3 of queues",
                                       "function 4 of queues", "function 5 of queues", "function 6 of queues"};
constexpr const char *NAMES_27[] = {"function 0 of table 27", "function 1 of table 27", "function 2 of table 27", "function 3 of table 27"};

// What a caller gets from a function that is not there.
enum class Missing {
  FAILURE,
  SIZE,           // of memory for something that then cannot be made
  NUMBER,         // none of them
  WITHOUT_RESULT, // it makes something, and has no other way to say that it did not: the device is lost
  STRUCTURE
};
constexpr Missing missing_kind(std::string_view name) {
  if (name == "GetProgramIdentifier") return Missing::STRUCTURE;
  if (name.starts_with("Calc")) return Missing::SIZE;
  for (auto n : {"GetPresentPrivateDriverDataSize", "CheckResourceAllocationHandle", "GetShaderIdentifier", "GetShaderStackSize", "GetPipelineStackSize"})
    if (name == n) return Missing::NUMBER;
  for (auto n : {"CreateShaderResourceView", "CreateConstantBufferView", "CreateSampler", "CreateUnorderedAccessView", "CreateDepthStencilView",
                 "CreateSamplerFeedbackUnorderedAccessView", "CopyDescriptors", "CopyDescriptorsSimple", "CreateAmplificationShader", "CreateMeshShader"})
    if (name == n) return Missing::WITHOUT_RESULT;
  return Missing::FAILURE;
}
