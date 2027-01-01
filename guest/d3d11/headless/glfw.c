// libglfw.so.3 for a host without windows: there is no monitor, and a window cannot be made, so most
// of these are never called.
#include <GLFW/glfw3.h>

// DXVK takes an empty list for an error. This one is not used without a window.
const char **glfwGetRequiredInstanceExtensions(uint32_t *count) {
  static const char *names[] = {"VK_KHR_surface"};
  *count = 1;
  return names;
}
int glfwVulkanSupported(void) { return 1; }
GLFWmonitor **glfwGetMonitors(int *count) { return *count = 0, (GLFWmonitor **)0; }
GLFWmonitor *glfwGetPrimaryMonitor(void) { return 0; }
const GLFWvidmode *glfwGetVideoMode(GLFWmonitor *m) { return (void)m, (GLFWvidmode *)0; }
const GLFWvidmode *glfwGetVideoModes(GLFWmonitor *m, int *count) { return (void)m, *count = 0, (GLFWvidmode *)0; }
void glfwGetMonitorWorkarea(GLFWmonitor *m, int *x, int *y, int *w, int *h) { (void)m, *x = *y = *w = *h = 0; }
int glfwCreateWindowSurface(void *instance, GLFWwindow *w, const void *alloc, void *surface) {
  (void)instance, (void)w, (void)alloc, (void)surface;
  return -7; // VK_ERROR_EXTENSION_NOT_PRESENT
}
int glfwGetWindowAttrib(GLFWwindow *w, int what) { return (void)w, (void)what, 0; }
void glfwGetWindowSize(GLFWwindow *w, int *x, int *y) { (void)w, *x = *y = 0; }
void glfwSetWindowMonitor(GLFWwindow *w, GLFWmonitor *m, int x, int y, int width, int height, int rate) {
  (void)w, (void)m, (void)x, (void)y, (void)width, (void)height, (void)rate;
}
void glfwSetWindowSize(GLFWwindow *w, int x, int y) { (void)w, (void)x, (void)y; }
