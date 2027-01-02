# Direct3D 12 on the host's GPU

`wkgpu12.dll` will be a display driver for Microsoft's `d3d12.dll`. It turns the driver's interface into calls
of [vkd3d-proton](https://github.com/HansKristian-Work/vkd3d-proton), which makes Vulkan of them. What is here now is
its core, which knows nothing of Windows, and tests of it that run on Linux. There is no DLL yet.

| File | |
| --- | --- |
| `ddi.h` | our own declarations of the interface, from Microsoft's public documentation and from what the runtime was seen to pass. No header of Microsoft's was used. |
| `core` | the functions that the runtime calls |
| `shader` | a container of a shader, made again from the code and the signatures that a driver gets |
| `parts` | root signatures and pipelines, and the checks of what they are made of |
| `create` | a device of vkd3d-proton's |
| `core_test`, `draw_test` | tests without and with a GPU. `draw_test bench` measures, `draw_test damage` tries damaged parts. |

`build.sh DIR` fetches vkd3d-proton and builds; `test.sh DIR LIBVULKAN` draws. With `CHECK=1` the compiler
checks memory too.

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
