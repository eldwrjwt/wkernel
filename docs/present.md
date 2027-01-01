# Present: how a picture of the Direct3D driver gets to a window

Marks: **[M]** measured or observed here, **[D]** Microsoft's public documentation, **[A]** assumed.
Measured on Windows 11 in dwm's session, drawn by lavapipe, as the build machine has no GPU.

## In short

- **Our adapter draws and has no screen.** Another one has it, WARP in practice, and dwm runs there.
- **Windows has a path for that,** made for laptops with two GPUs. A documented bit of the miniport
  switches it on, `CrossAdapterResource` **[D]**. There is no miniport without `wkgpu.dll`, so nothing
  changes where the driver is not installed.
- **Flip model, with one copy per frame:** from the GPU to memory that both adapters read.
- **Not seen moving on the screen yet.** dwm shows an early picture of a flipping window and then no newer one,
  with WARP alone just as with this driver **[M]**. Where another window below changes, the newer picture does appear
  **[M]**, so dwm has it and does not know that it changed. `window_test` shows this.
- **Blt model is not written yet.** Nor are surfaces that a program itself shares.
- **`Present` does not wait for the GPU.** The kernel lets dwm read a picture when Vulkan is done with it.

## 1. What happens in a frame (flip)

All **[M]**.

1. When the swap chain is made, dxgkrnl makes one surface for each back buffer: a "GDI surface for two
   adapters", whose layout our miniport says. The driver opens it. It is linear, rows begin at multiples of
   128 bytes, their number is a multiple of 4 **[D]**. Back buffers themselves are ordinary images of DXVK's.
2. `acquire`, once all surfaces have been used: our work after it waits until dwm no longer shows that one.
3. A copy of the back buffer, or of its changed rectangles, to the surface.
4. `release`: dwm may read it when our work so far is done.
5. Back buffers and surfaces are exchanged. Then dxgi gives the surface to dwm.

Who waits for whom is dxgi's affair. The driver gets tokens for 2 and 4 and passes them on.

## 2. From Vulkan to the surface

- **Import.** The surface is memory of dxgkrnl's, mapped in the process as long as it is open. Vulkan takes it
  once as a buffer (`VK_EXT_external_memory_host`). A frame then is one `vkCmdCopyImageToBuffer` among
  DXVK's own commands, and the processor never touches a pixel.
- **Fallback.** Where Vulkan lacks the extension, or refuses the memory, the GPU copies to a buffer of its own
  and the processor copies the changed rows from there. That is said once in the log. `WKGPU_STAGING` in the
  environment asks for it, for tests. The picture is the same **[M]**.
- One function does this, `import` in `guest/d3d11/surface.cpp`. Real GPUs were not tried. I expect amdgpu to refuse
  memory that is a mapping of a file, as ours is, and Turnip to lack the extension; both then take the fallback
  **[A]**. The way without that copy is a dma-buf of the same memory, through the host's interface.

| | 1280x720 | 1920x1080 | 3840x2160 |
|---|---|---|---|
| Size of one copy | 3.7 MB | 8.3 MB | 33.2 MB |
| Image to imported memory, lavapipe **[M]** | 0.30 ms | 0.33 ms | 1.79 ms |
| What the fallback adds, a `memcpy` **[M]** | 0.14 ms | 0.27 ms | 2.43 ms |

## 3. Order

The driver has two contexts of the kernel and two fences.

| | Kernel | Driver |
|---|---|---|
| Before our work | context 1: waits for dwm's token, then raises the fence "arrived" | DXVK's next submission waits for a Vulkan semaphore. A thread of ours waits for "arrived" and raises it. If it has arrived already, nobody waits. |
| After our work | context 2: waits for the fence "done", then gives our token | when Vulkan has finished the frame, the thread of DXVK's that follows its work raises "done" |

- **Loss of the device:** DXVK then drops commands without a signal. The release hangs on the life of those
  commands, not on a signal, so it comes in any case. Without it, dwm's side waits in the kernel for ever **[M]**.
- **The kernel refuses something:** the surface is released at once, and the error is reported.
- **Closing a surface** waits for the GPU, as nobody may write to the memory afterwards.
- **A wait that never ends,** because dwm dies while it shows a surface, was not tried.

## 4. Vsync, latency, size, full screen

- **Vsync:** interval 1 blocks at dwm's pace, interval 0 does not. 1000x700, 3 buffers, quiet machine, this driver and
  WARP in turns, 7 series each **[M]**:

| | Frames | Each | Longest | Over 35 ms |
|---|---|---|---|---|
| Driver, interval 1 | 4,200 | 15.6 ms | 30.3 ms | 0 |
| WARP, interval 1 | 4,200 | 15.6 ms | 30.5 ms | 0 |
| Driver, interval 0 | 14,000 | 1.0 ms | 6.0 ms | 0 |
| WARP, interval 0 | 14,000 | 0.13 ms | 1.0 ms | 0 |

  The same with other work on the machine: 1 of 4,200 over 35 ms with the driver (40 ms), 3 with WARP (72 ms at most).

- **Latency:** dxgi's limit is 3 frames unless the program says otherwise **[M]**. Ours adds the time of the copy.
- **Resize:** 300 in a row succeed, 5.7 ms each with four frames, against 1.8 with WARP. Each surface was freed again. **[M]**
- **Formats:** BGRA, RGBA, 10 bits and 16 bit floats. **[M]**
- **Full screen:** `SetFullscreenState` gives `DXGI_ERROR_UNSUPPORTED`, as the adapter has no screen **[M]**. A
  window without borders is an ordinary window.
- **Minimized and hidden windows** get 0 from `Present`, as dxgi answers. **[M]**

## 5. Which adapter a program gets

"Hardware" without more is the adapter of the screen, so WARP. A program gets ours if it asks dxgi for high
performance, or if the user has chosen that for it in Windows's graphics settings. **[M]**

## 6. Blt, as seen in an experiment

Not written yet; all **[M]**.

- At the first `Present` dxgi has the driver make one shared surface itself. Each frame is copied there, and the
  adapter of the screen copies it into the window's surface: two copies.
- After `ResizeBuffers` dxgi takes another way: `Present1` without a destination.

## 7. Later, without a copy

Only two adapters make the copy necessary, and dxgi asks for it, not our code. All **[A]**:

| Who shows it | Memory | Copies |
|---|---|---|
| dwm on our adapter, flip | an image of ours, shared by handle | 0, then dwm |
| Full screen on our adapter, SDL or Wayland | the back buffer is a dma-buf and is handed over | 0 |
| Full screen on our adapter, Android | the back buffer is an `AHardwareBuffer`, to the surface | 0 |
| VNC | read by the processor to be encoded | 1, of what has changed |

## 8. Tests

- `present_test`, on Linux: pictures, parts of pictures, order, refusals of the kernel, loss of the device, by
  import and by fallback. The kernel and dwm are played by the test.
- In Windows 11: Dear ImGui's `example_win32_directx11` with its swap effect set to `FLIP_DISCARD`. Apart from the
  time it prints, no pixel of the early picture that dwm keeps differs by more than 2 of 255 from that of WARP. **[M]**
