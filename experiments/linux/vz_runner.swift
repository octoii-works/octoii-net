import Darwin
import Foundation
import Virtualization

// Minimal, auditable macOS Virtualization.framework launcher for Stage 5E
// isolated ARM64 Linux verification.
//
// Security & isolation invariants:
//   - networkDevices = []          (airgapped loopback `lo` only; no exposed ports)
//   - directorySharingDevices = [] (no host directories or credentials mounted)
//   - readOnly: true block disk    (/dev/vda payload cannot modify host storage)
//   - strict integer bounds on CPU, RAM, and wall-clock watchdog
//   - dual-stage hard watchdog: requests vm.stop() AND arms an independent
//     global-queue _exit(124) fallback so a hung stop callback can never stall

struct Args {
    var kernel: String = ""
    var initrd: String = ""
    var disk: String = ""
    var cmdline: String = "console=hvc0 rdinit=/octoii-init panic=1 quiet"
    var cpus: Int = 4
    var memMiB: UInt64 = 8192
    var timeoutSec: Int = 900
}

func parseStrictPositiveInt(_ raw: String, name: String, min: Int, max: Int) -> Int {
    guard let v = Int(raw), v >= min, v <= max else {
        fputs("VZ_ARG_ERROR: \(name) must be an integer in [\(min), \(max)], got '\(raw)'\n", stderr)
        exit(2)
    }
    return v
}

func parseArgs() -> Args {
    var a = Args()
    let argv = CommandLine.arguments
    var i = 1
    while i < argv.count {
        guard i + 1 < argv.count else {
            fputs("Missing value for \(argv[i])\n", stderr)
            exit(2)
        }
        switch argv[i] {
        case "--kernel": i += 1; a.kernel = argv[i]
        case "--initrd": i += 1; a.initrd = argv[i]
        case "--disk": i += 1; a.disk = argv[i]
        case "--cmdline": i += 1; a.cmdline = argv[i]
        case "--cpus":
            i += 1
            a.cpus = parseStrictPositiveInt(argv[i], name: "--cpus", min: 1, max: 16)
        case "--mem-mib":
            i += 1
            a.memMiB = UInt64(parseStrictPositiveInt(argv[i], name: "--mem-mib", min: 512, max: 16384))
        case "--timeout-s":
            i += 1
            a.timeoutSec = parseStrictPositiveInt(argv[i], name: "--timeout-s", min: 10, max: 3600)
        default:
            fputs("Unknown arg: \(argv[i])\n", stderr)
            exit(2)
        }
        i += 1
    }
    if a.kernel.isEmpty || a.initrd.isEmpty || a.disk.isEmpty {
        fputs("Usage: vz_runner --kernel PATH --initrd PATH --disk PATH [--cmdline STR] [--cpus N] [--mem-mib N] [--timeout-s N]\n", stderr)
        exit(2)
    }
    return a
}

final class VMDelegate: NSObject, VZVirtualMachineDelegate {
    let onDone: (Int32) -> Void
    init(onDone: @escaping (Int32) -> Void) { self.onDone = onDone }
    func guestDidStop(_ virtualMachine: VZVirtualMachine) { onDone(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("VZ_ERROR: VM stopped with error: \(error)\n", stderr)
        onDone(1)
    }
}

let args = parseArgs()

guard VZVirtualMachine.isSupported else {
    fputs("VZ_UNSUPPORTED: Virtualization.framework is not supported on this host\n", stderr)
    exit(2)
}

let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: args.kernel))
bootLoader.initialRamdiskURL = URL(fileURLWithPath: args.initrd)
bootLoader.commandLine = args.cmdline

let config = VZVirtualMachineConfiguration()
config.bootLoader = bootLoader
config.cpuCount = max(
    VZVirtualMachineConfiguration.minimumAllowedCPUCount,
    min(args.cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount)
)
config.memorySize = args.memMiB * 1024 * 1024

let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
guard let devNull = FileHandle(forReadingAtPath: "/dev/null") else {
    fputs("VZ_ERROR: unable to open /dev/null\n", stderr)
    exit(1)
}
serial.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: devNull,
    fileHandleForWriting: FileHandle.standardOutput
)
config.serialPorts = [serial]

let diskAttachment = try VZDiskImageStorageDeviceAttachment(
    url: URL(fileURLWithPath: args.disk),
    readOnly: true
)
config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]
config.directorySharingDevices = []
config.networkDevices = []
config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

try config.validate()

let queue = DispatchQueue(label: "octoii.vz")
let vm = VZVirtualMachine(configuration: config, queue: queue)
var finished = false
let exitWith: (Int32) -> Void = { code in
    if finished { return }
    finished = true
    fflush(stdout)
    fflush(stderr)
    exit(code)
}
let delegate = VMDelegate(onDone: exitWith)
vm.delegate = delegate

// Primary watchdog on an independent global queue so even a wedged VM queue
// still fires on deadline; arms a 5-second hard _exit(124) fallback in case
// vm.stop()'s completion handler never returns.
let hardWatchdogQueue = DispatchQueue.global(qos: .userInteractive)
let timer = DispatchSource.makeTimerSource(queue: hardWatchdogQueue)
timer.schedule(deadline: .now() + .seconds(args.timeoutSec))
timer.setEventHandler {
    fputs("VZ_TIMEOUT: guest exceeded \(args.timeoutSec)s hard deadline; stopping VM\n", stderr)
    fflush(stderr)
    hardWatchdogQueue.asyncAfter(deadline: .now() + .seconds(5)) {
        fputs("VZ_HARD_EXIT: vm.stop did not return within 5s; forcing _exit(124)\n", stderr)
        fflush(stderr)
        Darwin._exit(124)
    }
    queue.async {
        if vm.canStop {
            vm.stop { _ in exitWith(124) }
        } else {
            exitWith(124)
        }
    }
}
timer.resume()

queue.async {
    vm.start { result in
        if case .failure(let err) = result {
            fputs("VZ_START_ERROR: \(err)\n", stderr)
            exitWith(1)
        }
    }
}

dispatchMain()
