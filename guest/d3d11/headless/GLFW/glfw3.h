// Stands in for GLFW where DXVK is built for a host without windows: DXVK wants one of the libraries
// for windows, and loads it when it starts. This has what DXVK's source names, written from GLFW's
// documentation. Nothing of GLFW is copied.
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct GLFWmonitor GLFWmonitor;
typedef struct GLFWwindow GLFWwindow;
typedef struct GLFWvidmode {
  int width, height, redBits, greenBits, blueBits, refreshRate;
} GLFWvidmode;
#define GLFW_ICONIFIED 0x00020002
#ifdef __cplusplus
}
#endif
