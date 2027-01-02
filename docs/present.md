# Present: how a picture of the Direct3D driver gets to a window

Marks: **[M]** measured or observed here, **[D]** Microsoft's public documentation, **[A]** assumed.
Measured on Windows 11 in dwm's session, drawn by lavapipe, as the build machine has no GPU.

## In short

- **Our adapter draws and has no screen.** Another one has it, WARP in practice, and dwm runs there.
- **Windows has a path for that,** made for laptops with two GPUs. A documented bit of the miniport
  switches it on, `CrossAdapterResource` **[D]**. There is no miniport without `wkgpu.dll`, so nothing
  changes where the driver is not installed.
- **Flip model, with one copy per frame:** from the GPU to memory that both adapters read.
- **Blt model, with two copies:** ours to the same kind of memory, and one that the other adapter makes into the
  window.
- **Seen moving on the screen:** `window_test`, with both models, before and after a change of size, beside the same
  windows drawn by WARP **[M]**.
- **Images that programs share** between devices and processes work on our adapter, without a copy, see 7.
- **`Present` does not wait for the GPU.** The kernel lets dwm read a picture when Vulkan is done with it. The one
  exception is the first frame after `ResizeBuffers` with the blt model, see 6.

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
- **The program dies while the GPU copies:** its surfaces are freed, and dwm goes on. A program with six windows, two
  of them ours and a frame every 3 ms, was killed 80 times at different moments: each time it ended, and the
  next one drew **[M]**. With lavapipe this shows only the kernel's side, as the GPU is threads of
  the process that dies. With a real GPU the host's driver keeps imported pages until its work is done **[A]**, so nothing
  foreign is overwritten on the host. But those pages are the memory of our kernel's section: if it gives the same
  pages to somebody else at once, a late copy could still write there **[A]**. Not tried, for want of a GPU.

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

dwm does not load the driver at all, and LogonUI and Explorer ask for a device without threads of the driver's, which
we refuse as DXVK has some, so they draw with WARP as before **[M]**. When LogonUI was given a device all the same, it
shared its textures, probably with dwm on the other adapter **[A]**, had `Present1` refused for them, and made new
devices for ever before a black screen **[M]**.

## 6. Blt

All **[M]**.

- At the first `Present` dxgi has the driver make one shared surface itself, of the same kind. Each frame is copied
  there, in the order of 3, and the adapter of the screen copies it into the window's surface.
- After each `ResizeBuffers` dxgi throws that surface away and has the **kernel** show one frame: `Present1` without a
  destination. With the next frame it makes a surface again. I do not know why; a program that draws once
  after a change of size shows nothing if that frame is refused.
- For that frame the driver copies the picture into a surface of its own, waits for the GPU, and hands the surface to
  the kernel. dxgkrnl has our miniport copy it into memory of dxgkrnl's, which the miniport does with the processor,
  and puts it into the window. dxgkrnl reads the copy before `Present` returns, so that one frame waits for
  the GPU in any case.
- The miniport makes other orders of colours and 10 bits into the kernel's BGRA. It refuses 16 bit floats there: that
  one frame is not shown and its `Present` answers `DXGI_STATUS_OCCLUDED`; the device stays, and `Present` succeeds
  again from the next frame on. With WARP no frame is lost. **[M]**

1000x700, 7 series each, in turns, other work on the machine (load of 3 on 16 cores) **[M]**:

| | Frames | Each | Longest | Over 35 ms |
|---|---|---|---|---|
| Driver, interval 1 | 4,200 | 15.6 ms | 31.5 ms | 0 |
| WARP, interval 1 | 4,200 | 15.6 ms | 31.7 ms | 0 |
| Driver, interval 0 | 14,000 | 1.2 ms | 4.6 ms | 0 |
| WARP, interval 0 | 14,000 | 0.7 ms | 3.4 ms | 0 |

An early experiment had one frame of 379 ms. It did not come again in these 18,200.

## 7. Images that programs share

Chrome draws in one process and puts the page together with another device. Such a texture is one image in one piece
of the GPU's memory, which every device of our adapter can have, in any process.

- **The memory** is an opaque descriptor of Vulkan's (`VK_KHR_external_memory_fd`), which our kernel keeps. It belongs
  to an allocation of dxgkrnl's. The guest has only a number for it.
- **Who may have it:** dxgkrnl checks the handle that somebody opens. The kernel takes the number only from a process that has
  the allocation open, so the number alone gives nothing. Vulkan cannot import memory for reading only, so a
  handle that allows no more is refused, with `E_ACCESSDENIED`; WARP opens it **[M]**.
- **How long it stays:** until the last allocation and the last device let go, also when a process is killed. 40 times
  two processes were killed while they shared images: no image was left, and the others went on **[M]**.
- **Keyed mutexes:** the runtime does not tell the driver that an image has one. When a program takes the mutex, the
  runtime has the kernel let the contexts of the device wait; when it gives the mutex back, it calls the driver first
  and then signals **[M]**. So the driver puts "done" of 3 before that signal, and from the first shared image on
  each submission asks for "arrived". The processor does not wait: 60 rounds between two devices were handed over in 2 to
  3 ms, and the GPU was done 70 to 120 ms later with every number right; without the order the numbers are wrong **[M]**.
- **Shared fences** (`ID3D11Fence`): the runtime makes them in the kernel and does not tell the driver. To signal or to
  wait it flushes, and then has all contexts of the device do it **[M]**. So each flush puts "done" of 3 before what
  comes, and the next submission asks for "arrived". That costs 4 µs of the processor's time for a flush, also
  without fences **[M]**, as nothing tells the two apart. The contexts are made with the device: later is too late for the
  first signal **[M]**. A device that goes while it waits for what never comes is let go after 2 seconds.
- **Without a mutex or a fence** there is no order but what the programs make themselves, as in Windows.
- **Possible so far:** textures of two dimensions for drawing and reading, without data at the start, in all formats
  that the host's Vulkan can share. Buffers are not written.
- **Another host:** only `export` and `import` in `src/gpu/share.rs` and `number_of` and `shared` in
  `guest/d3d11/surface.cpp` know what kind of memory it is. A dma-buf or an `AHardwareBuffer` would go there.

## 8. Later, without a copy

Only two adapters make the copy necessary, and dxgi asks for it, not our code. All **[A]**:

| Who shows it | Memory | Copies |
|---|---|---|
| dwm on our adapter, flip | an image of ours, shared by handle | 0, then dwm |
| Full screen on our adapter, SDL or Wayland | the back buffer is a dma-buf and is handed over | 0 |
| Full screen on our adapter, Android | the back buffer is an `AHardwareBuffer`, to the surface | 0 |
| VNC | read by the processor to be encoded | 1, of what has changed |

## 9. What the driver does not do

- **A stream that is kept and drawn too:** DXVK only keeps it, and nothing is drawn **[M]**. Kept straight from the
  vertex shader, without a geometry shader, it must be points **[D]**. Both are so with DXVK's own API as well.
- **Predicates and the least level of an image:** DXVK ignores both **[D]**, so what a predicate would skip is drawn.
- **Video:** there is no video device. Chrome says so and decodes on the processor **[A]**.

## 10. Tests

- `present_test`, on Linux: pictures, parts of pictures, a picture that the kernel shows, order, refusals of the
  kernel, loss of the device, by import and by fallback. The kernel and dwm are played by the test.
- `share_test.exe`, in Windows: images between two devices and two processes, with each kind of handle, their order by
  mutex and by fence, and rights. `share_test.exe kill 20` ends the other processes in the middle. `share_test.exe warp` is the same with WARP.
- `window_test.exe`, in Windows: windows with the number of each frame, for three adapters and both models.
  `window_test.py` reads the numbers from pictures of the screen and says whether they go on.
