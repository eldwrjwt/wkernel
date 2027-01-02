# Direct3D 12 on the host's GPU

`wkgpu12.dll` is a display driver for Microsoft's `d3d12.dll`. It turns the driver's interface into calls of
[vkd3d-proton](https://github.com/HansKristian-Work/vkd3d-proton), which makes Vulkan of them. All but `windows` knows
nothing of Windows, and its tests run on Linux.

It is not complete: it draws, with buffers, images and samplers for the shaders, counts what it draws, and shows
pictures in windows. Bundles, heaps alone, tiled resources and ray tracing are not written yet, and
how fast the clock of the GPU runs is not told. A function that is not written says so once in the log, and fails
where it can.

| File | |
| --- | --- |
| `ddi.h` | our own declarations of the interface, from Microsoft's public documentation and from what the runtime was seen to pass. No header of Microsoft's was used. |
| `adapter` | `OpenAdapter12`: what the GPU can do, versions, the tables of functions |
| `core` | the functions that the runtime calls |
| `missing` | the names of all of them, and what one that is not written yet answers |
| `order` | the order between a queue and the kernel's fences |
| `surface` | a picture for the screen, in memory of the system |
| `shader` | a container of a shader, made again from the code and the signatures that a driver gets |
| `parts` | root signatures and pipelines, and the checks of what they are made of |
| `views` | what a view says, in the words of the API |
| `create`, `settings` | a device of vkd3d-proton's, and its settings |
| `windows` | the export and the log |
| `core_test`, `draw_test` | tests without and with a GPU. `draw_test bench` measures, `draw_test damage` tries damaged parts. |
| `scenes`, `runtime` | pictures that `draw_test` and `guest_test` both draw, and how `draw_test` draws them with the tables of the driver. With `WKGPU_PICTURES` both save them into that directory. |
| `guest_test` | `guest_test12.exe`, for the guest: a triangle and the scenes on the first adapter and on WARP, the order of queues, what is too much, processes that are killed |
| `window_test` | `window_test12.exe`, for the guest: moving windows on the GPU and on WARP, and which driver drew them. `../d3d11/window_test.py --12` reads pictures of the screen. |
| `lose` | for tests: a Vulkan that loses the device when it is told to |

`build.sh DIR` fetches vkd3d-proton and builds; `test.sh DIR LIBVULKAN` draws on Linux. With `CHECK=1` the compiler
checks memory in the tests too.

## In the guest

Put `wkgpu12.dll` into `C:\Windows\System32` beside `wkgpu.dll` ([d3d11](../d3d11)) and `vulkan-1.dll`, and start with
`--vulkan`. Without the file nothing changes: Direct3D 12 stays on WARP. `WKGPU_LOG` names a file for the log of the
driver. If it ends in `\` it is a directory, with one file for each process.

vkd3d-proton would keep compiled shaders in a file in the program's directory, and write messages to the program's
standard error. Here it does not, unless `VKD3D_SHADER_CACHE_PATH` says where, and `VKD3D_DEBUG` how much.

The runtime makes no device for a driver that has less than 4000 samplers in a heap, or not all numbers of samples for drawing
without targets. vkd3d-proton has 2048, and 1 sample, so the driver has to claim more. What is too much then fails when it is
made, and the device stays good.

Whatever goes wrong, the program hears that memory is short: with any other error of a driver the runtime gives up the device. The log has
the real reason.

Indirect arguments that change more than the numbers of a draw or a dispatch, like a constant or a vertex buffer, need
`VK_EXT_device_generated_commands`. Without it vkd3d-proton would draw and leave the changes out, so the driver has it refuse them.

`guest_test12.exe` also loses the device on purpose if `lose.dll` stands in for the Vulkan library: in `System32`, rename
`vulkan-1.dll` to `vulkan-2.dll` and copy `lose.dll` to `vulkan-1.dll`.

Microsoft's runtime refuses `ResolveSubresourceRegion` for a driver without programmable sample positions, which vkd3d-proton does
not have. The function is written, but no program gets to it. `ResolveSubresource` works.

## A picture in a window

The GPU's adapter has no screen of its own, so dxgi has the kernel make one surface for each back buffer, in memory of
the system, and the driver opens it. `Present` is then a list of the runtime's own that copies the back buffer into
the surface. Vulkan takes the memory as it is, so the GPU writes where dwm reads. Where Vulkan does not take it, the
processor copies the picture once the GPU is done and before the kernel hears of that, and the log says so.

This needs dwm: Microsoft's runtime makes no swap chain for Direct3D 12 without it, on WARP neither.

## What a real GPU has to show

So far all this ran on llvmpipe only, which forgives more than others may.

- llvmpipe takes the system's memory for a surface. Whether another driver does, with the alignment of its rows, is not known.
- The runtime says the same of a cube and of an array of one cube, so the driver takes it for an array where the image
  has more than six slices. If a shader reads the other kind, view and shader do not agree, which Vulkan does not allow:
  a `TextureCubeArray` on an image of six slices, and a `TextureCube` on a larger one. llvmpipe reads both as WARP does.

## Licence

The files here have the licence of this repository, Apache 2.0. vkd3d-proton has the **LGPL 2.1**. It is not part of
this repository: `build.sh` fetches a fixed version and uses it without a change. The repository has none of its source,
and we do not publish built files.

What `build.sh` builds has vkd3d-proton linked in. **Whoever passes on a built `wkgpu12.dll`, or one of these tests, has to
meet the LGPL 2.1**: among other things say that vkd3d-proton is in it, add the licence, offer the source of
vkd3d-proton, and make it possible to link the file again with a changed version of it.

## Damaged shaders

A number that says how long something is, or where it is, is checked against the others before it is used, and what does
not fit fails the creation of the pipeline. The inside of the bitcode is for vkd3d-proton to read, and **its reader
trusts it: damaged bitcode can end the process**. In the guest the runtime compares the checksum of the container
first and refuses a damaged one without calling the driver (seen with one changed bit, with the changed checksum and with none).
What remains is a program that signs damaged code itself, and that ends only that program.
