// Package preload 标记现有的进程级接入方式。实际 Hook 仍在 libthreshold/src/hook.c，
// 由业务进程启动时加载 threshold.so；这里不重复实现 C 动态库。
package preload
