import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart' show calloc;

/// 把子进程绑定到本进程的 Job Object（KILL_ON_JOB_CLOSE）。
///
/// 效果：客户端无论以何种方式退出（点 X、任务栏关闭、崩溃、被 kill），
/// Windows 内核都会随之收割自动拉起的服务端子进程 —— 此前 detached 拉起
/// 的服务端会在客户端关闭后变成孤儿窗口，一直占着端口。
///
/// 失败一律静默（教学 PoC，不能因守护失败阻断主流程）。
void bindChildToClientLifetime(int childPid) {
  if (!Platform.isWindows) return;
  try {
    final kernel32 = DynamicLibrary.open('kernel32.dll');

    // CreateJobObjectW(name: LPCWSTR, attr: SECURITY_ATTRIBUTES*) → HANDLE
    final createJob = kernel32.lookupFunction<
        Pointer<Void> Function(Pointer<Uint16> name, Pointer<Void> attr),
        Pointer<Void> Function(Pointer<Uint16>, Pointer<Void>)>(
        'CreateJobObjectW');
    // SetInformationJobObject(job: HANDLE, class: INT, info: LPVOID, len: DWORD) → BOOL
    final setInfo = kernel32.lookupFunction<
        Int32 Function(Pointer<Void> job, Int32 infoClass, Pointer<Void> info,
            Uint32 len),
        int Function(Pointer<Void>, int, Pointer<Void>, int)>(
        'SetInformationJobObject');
    // OpenProcess(access: DWORD, inherit: BOOL, pid: DWORD) → HANDLE
    final openProc = kernel32.lookupFunction<
        Pointer<Void> Function(Uint32 access, Int32 inherit, Uint32 pid),
        Pointer<Void> Function(int, int, int)>('OpenProcess');
    final assign = kernel32.lookupFunction<
        Int32 Function(Pointer<Void> job, Pointer<Void> proc),
        int Function(Pointer<Void>, Pointer<Void>)>('AssignProcessToJobObject');
    final closeHandle = kernel32.lookupFunction<
        Int32 Function(Pointer<Void> h), int Function(Pointer<Void>)>(
        'CloseHandle');

    // PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
    final proc = openProc(0x0100 | 0x0001, 0, childPid);
    if (proc == nullptr) return;

    final job = createJob(nullptr, nullptr);
    if (job == nullptr) {
      closeHandle(proc);
      return;
    }

    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION（x64 共 144 字节），
    // 只需把 BASIC 部分 LimitFlags 置为 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000)
    const size = 144;
    final info = calloc<Uint8>(size);
    try {
      // BASIC.LimitFlags 位于偏移 16（两个 LARGE_INTEGER 之后）
      final flags = (info + 16).cast<Uint32>();
      flags.value = 0x2000;
      // JobObjectExtendedLimitInformation = 9
      if (setInfo(job, 9, info.cast<Void>(), size) != 0 &&
          assign(job, proc) != 0) {
        // job/proc 句柄有意不 Close：进程退出时内核关闭它们 → 杀掉子进程
        return;
      }
      closeHandle(job);
      closeHandle(proc);
    } finally {
      calloc.free(info);
    }
  } on Object {
    // 任何一步失败都不影响主流程（最坏回到旧行为：服务端独立存活）
  }
}
