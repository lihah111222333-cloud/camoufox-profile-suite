import AppKit
import AVFoundation
import CoreImage
import CoreMedia
import CoreVideo
import Darwin
import Foundation

// CamCapture (com.camoufoxstudio.capture):
// Standalone signed macOS capture app that owns camera TCC permission, captures
// 1280x720@30fps via AVFoundation, encodes JPEG q85 via CoreImage/ImageIO, and
// streams [4-byte big-endian uint32 length][JPEG bytes] over TCP 127.0.0.1:18766
// with drop-oldest backpressure so slow consumers always receive the latest frame.

let kBundleId = "com.camoufoxstudio.capture"

final class Logger {
    private let logPath: String
    private let lock = NSLock()

    init(logPath: String, truncate: Bool = true) {
        self.logPath = logPath
        let dir = (logPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if truncate {
            FileManager.default.createFile(atPath: logPath, contents: nil)
        } else if !FileManager.default.fileExists(atPath: logPath) {
            FileManager.default.createFile(atPath: logPath, contents: nil)
        }
    }

    func log(_ msg: String) {
        lock.lock()
        defer { lock.unlock() }
        let line = msg + "\n"
        fputs(line, stdout)
        fflush(stdout)
        if let data = line.data(using: .utf8),
           let fh = FileHandle(forWritingAtPath: logPath) {
            fh.seekToEndOfFile()
            fh.write(data)
            try? fh.close()
        }
    }
}

final class FrameHub {
    private let cond = NSCondition()
    private var latestSeq: UInt64 = 0
    private var latestJpeg: Data = Data()
    private var clientCount: Int = 0
    private var stopped: Bool = false

    func hasClients() -> Bool {
        cond.lock()
        defer { cond.unlock() }
        return clientCount > 0
    }

    func addClient(_ delta: Int) {
        cond.lock()
        clientCount = max(0, clientCount + delta)
        cond.unlock()
    }

    func publish(_ jpeg: Data) {
        cond.lock()
        latestSeq &+= 1
        latestJpeg = jpeg
        cond.broadcast()
        cond.unlock()
    }

    func waitNext(after seq: UInt64) -> (UInt64, Data)? {
        cond.lock()
        defer { cond.unlock() }
        while !stopped && latestSeq <= seq {
            cond.wait()
        }
        if stopped {
            return nil
        }
        return (latestSeq, latestJpeg)
    }

    func stop() {
        cond.lock()
        stopped = true
        cond.broadcast()
        cond.unlock()
    }
}

private func sendAll(fd: Int32, ptr: UnsafeRawPointer, count: Int) -> Bool {
    var sent = 0
    while sent < count {
        let n = Darwin.send(fd, ptr.advanced(by: sent), count - sent, 0)
        if n <= 0 {
            if errno == EINTR { continue }
            return false
        }
        sent += n
    }
    return true
}

final class TcpFrameServer {
    let port: UInt16
    private let hub: FrameHub
    private var listenFd: Int32 = -1
    private var stopped = false

    init(port: UInt16, hub: FrameHub) {
        self.port = port
        self.hub = hub
    }

    func start() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindRes != 0 {
            let err = Int(errno)
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
        if Darwin.listen(fd, 16) != 0 {
            let err = Int(errno)
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
        listenFd = fd

        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            self?.acceptLoop()
        }
    }

    private func acceptLoop() {
        while !stopped {
            var clientAddr = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(listenFd, $0, &len)
                }
            }
            if cfd < 0 {
                if errno == EINTR { continue }
                if stopped { break }
                usleep(10_000)
                continue
            }
            var yes: Int32 = 1
            setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            var sndBuf: Int32 = 512 * 1024
            setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndBuf, socklen_t(MemoryLayout<Int32>.size))

            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                self?.serveClient(fd: cfd)
            }
        }
    }

    private func serveClient(fd: Int32) {
        hub.addClient(1)
        defer {
            hub.addClient(-1)
            Darwin.close(fd)
        }
        var lastSeq: UInt64 = 0
        while !stopped {
            guard let (seq, jpeg) = hub.waitNext(after: lastSeq) else {
                break
            }
            lastSeq = seq
            if jpeg.isEmpty { continue }
            var lenBE = UInt32(jpeg.count).bigEndian
            let okHdr = withUnsafeBytes(of: &lenBE) { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return sendAll(fd: fd, ptr: base, count: 4)
            }
            if !okHdr { break }
            let okBody = jpeg.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return sendAll(fd: fd, ptr: base, count: raw.count)
            }
            if !okBody { break }
        }
    }

    func stop() {
        stopped = true
        if listenFd >= 0 {
            Darwin.shutdown(listenFd, SHUT_RDWR)
            Darwin.close(listenFd)
            listenFd = -1
        }
    }
}

final class CameraBridge: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    private let session = AVCaptureSession()
    private let captureQueue = DispatchQueue(label: "com.camoufoxstudio.capture.queue", qos: .userInteractive)
    private let ciContext = CIContext(options: [.useSoftwareRenderer: false])
    private let colorSpace = CGColorSpaceCreateDeviceRGB()
    private let hub: FrameHub
    private let targetWidth: Int
    private let targetHeight: Int
    private let targetFps: Int32
    private let quality: CGFloat
    private var frameCount: UInt64 = 0
    private(set) var deviceName: String = "Unknown"

    init(hub: FrameHub, width: Int = 1280, height: Int = 720, fps: Int32 = 30, quality: CGFloat = 0.85) {
        self.hub = hub
        self.targetWidth = width
        self.targetHeight = height
        self.targetFps = fps
        self.quality = quality
        super.init()
    }

    private func pickPreset() -> AVCaptureSession.Preset {
        if targetWidth <= 640 && targetHeight <= 480 && session.canSetSessionPreset(.vga640x480) {
            return .vga640x480
        }
        if session.canSetSessionPreset(.hd1280x720) {
            return .hd1280x720
        }
        return .high
    }

    func start() throws {
        session.beginConfiguration()
        session.sessionPreset = pickPreset()

        guard let device = AVCaptureDevice.default(for: .video) else {
            session.commitConfiguration()
            throw NSError(domain: "CamCapture", code: 1, userInfo: [NSLocalizedDescriptionKey: "未找到可用视频摄像头设备"])
        }
        deviceName = device.localizedName

        let input = try AVCaptureDeviceInput(device: device)
        guard session.canAddInput(input) else {
            session.commitConfiguration()
            throw NSError(domain: "CamCapture", code: 2, userInfo: [NSLocalizedDescriptionKey: "无法添加摄像头输入"])
        }
        session.addInput(input)

        let output = AVCaptureVideoDataOutput()
        output.videoSettings = [
            kCVPixelBufferPixelFormatTypeKey as String: Int(kCVPixelFormatType_32BGRA)
        ]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: captureQueue)
        guard session.canAddOutput(output) else {
            session.commitConfiguration()
            throw NSError(domain: "CamCapture", code: 3, userInfo: [NSLocalizedDescriptionKey: "无法添加视频输出"])
        }
        session.addOutput(output)
        session.commitConfiguration()

        do {
            try device.lockForConfiguration()
            let targetDuration = CMTime(value: 1, timescale: targetFps)
            for range in device.activeFormat.videoSupportedFrameRateRanges {
                if Double(targetFps) >= range.minFrameRate && Double(targetFps) <= range.maxFrameRate {
                    device.activeVideoMinFrameDuration = targetDuration
                    device.activeVideoMaxFrameDuration = targetDuration
                    break
                }
            }
            device.unlockForConfiguration()
        } catch {
            // Keep camera default frame rate if locking fails
        }

        session.startRunning()
    }

    func stop() {
        if session.isRunning {
            session.stopRunning()
        }
    }

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        frameCount &+= 1
        // Always warm up first 3 frames; afterwards encode only when a TCP client is connected
        if frameCount > 3 && !hub.hasClients() {
            return
        }
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        autoreleasepool {
            var ciImg = CIImage(cvPixelBuffer: pb)
            let pbW = CVPixelBufferGetWidth(pb)
            let pbH = CVPixelBufferGetHeight(pb)
            if pbW != targetWidth || pbH != targetHeight {
                let sx = CGFloat(targetWidth) / CGFloat(max(1, pbW))
                let sy = CGFloat(targetHeight) / CGFloat(max(1, pbH))
                ciImg = ciImg.transformed(by: CGAffineTransform(scaleX: sx, y: sy))
            }
            let opts: [CIImageRepresentationOption: Any] = [
                CIImageRepresentationOption(rawValue: kCGImageDestinationLossyCompressionQuality as String): quality
            ]
            if let jpeg = ciContext.jpegRepresentation(of: ciImg, colorSpace: colorSpace, options: opts) {
                hub.publish(jpeg)
            }
        }
    }
}

func authStatusName(_ st: AVAuthorizationStatus) -> String {
    switch st {
    case .notDetermined: return "notDetermined"
    case .restricted: return "restricted"
    case .denied: return "denied"
    case .authorized: return "authorized"
    @unknown default: return "unknown"
    }
}

func emitJson(_ obj: [String: Any], outPath: String? = nil) {
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
       let str = String(data: data, encoding: .utf8) {
        fputs(str + "\n", stdout)
        fflush(stdout)
        if let p = outPath, !p.isEmpty {
            let dir = (p as NSString).deletingLastPathComponent
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            try? (str + "\n").write(toFile: p, atomically: true, encoding: .utf8)
        }
    }
}

// ---- CLI argument parsing ----
signal(SIGPIPE, SIG_IGN)

var port: UInt16 = UInt16(ProcessInfo.processInfo.environment["CAMCAPTURE_PORT"] ?? "") ?? 18766
var width: Int = Int(ProcessInfo.processInfo.environment["CAMCAPTURE_WIDTH"] ?? "") ?? 1280
var height: Int = Int(ProcessInfo.processInfo.environment["CAMCAPTURE_HEIGHT"] ?? "") ?? 720
var fps: Int32 = Int32(ProcessInfo.processInfo.environment["CAMCAPTURE_FPS"] ?? "") ?? 30
var quality: CGFloat = CGFloat(Double(ProcessInfo.processInfo.environment["CAMCAPTURE_QUALITY"] ?? "") ?? 0.85)
var logPath = ProcessInfo.processInfo.environment["CAMCAPTURE_LOG"] ?? "/tmp/facecam/camcapture.log"
var pidPath = ProcessInfo.processInfo.environment["CAMCAPTURE_PID"] ?? "/tmp/facecam/camcapture.pid"
var checkOnly = false
var checkOutPath: String? = ProcessInfo.processInfo.environment["CAMCAPTURE_CHECK_OUT"]

let args = CommandLine.arguments
var i = 1
while i < args.count {
    switch args[i] {
    case "--check":
        checkOnly = true
    case "--check-out":
        if i + 1 < args.count { checkOutPath = args[i + 1]; i += 1 }
    case "--port":
        if i + 1 < args.count, let p = UInt16(args[i + 1]) { port = p; i += 1 }
    case "--width":
        if i + 1 < args.count, let v = Int(args[i + 1]), v > 0 { width = v; i += 1 }
    case "--height":
        if i + 1 < args.count, let v = Int(args[i + 1]), v > 0 { height = v; i += 1 }
    case "--fps":
        if i + 1 < args.count, let v = Int32(args[i + 1]), v > 0 { fps = v; i += 1 }
    case "--quality":
        if i + 1 < args.count, let q = Double(args[i + 1]) {
            quality = CGFloat(q > 1.0 ? min(1.0, q / 100.0) : min(1.0, max(0.1, q)))
            i += 1
        }
    case "--log-file":
        if i + 1 < args.count { logPath = args[i + 1]; i += 1 }
    case "--pid-file":
        if i + 1 < args.count { pidPath = args[i + 1]; i += 1 }
    default:
        break
    }
    i += 1
}

if checkOnly {
    let st = AVCaptureDevice.authorizationStatus(for: .video)
    let stName = authStatusName(st)
    let devName = AVCaptureDevice.default(for: .video)?.localizedName ?? ""
    if st == .authorized {
        emitJson([
            "ok": true,
            "status": stName,
            "bundleId": Bundle.main.bundleIdentifier ?? kBundleId,
            "device": devName,
            "pid": ProcessInfo.processInfo.processIdentifier
        ], outPath: checkOutPath)
        exit(0)
    } else {
        let msg = "摄像头权限未授权（status=\(stName)）：请到 系统设置 → 隐私与安全性 → 摄像头 中勾选 CamCapture，或运行 tccutil reset Camera \(kBundleId) 后重开"
        emitJson([
            "ok": false,
            "code": "TCC_DENIED",
            "status": stName,
            "bundleId": Bundle.main.bundleIdentifier ?? kBundleId,
            "device": devName,
            "message": msg
        ], outPath: checkOutPath)
        exit(3)
    }
}

let logger = Logger(logPath: logPath, truncate: true)
try? "\(ProcessInfo.processInfo.processIdentifier)\n".write(toFile: pidPath, atomically: true, encoding: .utf8)

let hub = FrameHub()
let server = TcpFrameServer(port: port, hub: hub)
let bridge = CameraBridge(hub: hub, width: width, height: height, fps: fps, quality: quality)

let app = NSApplication.shared
app.setActivationPolicy(.accessory)

func shutdownAndExit(_ code: Int32) {
    bridge.stop()
    hub.stop()
    server.stop()
    try? FileManager.default.removeItem(atPath: pidPath)
    exit(code)
}

let sigTermSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
signal(SIGTERM, SIG_IGN)
sigTermSrc.setEventHandler {
    logger.log("STOPPING signal=SIGTERM")
    shutdownAndExit(0)
}
sigTermSrc.resume()

let sigIntSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
signal(SIGINT, SIG_IGN)
sigIntSrc.setEventHandler {
    logger.log("STOPPING signal=SIGINT")
    shutdownAndExit(0)
}
sigIntSrc.resume()

func startServices() {
    do {
        try server.start()
        try bridge.start()
        logger.log("READY port=\(port) device=\"\(bridge.deviceName)\" \(width)x\(height)@\(fps)")
    } catch {
        logger.log("ERROR \(error.localizedDescription)")
        shutdownAndExit(1)
    }
}

let authStatus = AVCaptureDevice.authorizationStatus(for: .video)
switch authStatus {
case .authorized:
    startServices()
case .notDetermined:
    logger.log("AUTH_REQUESTING bundleId=\(kBundleId)")
    AVCaptureDevice.requestAccess(for: .video) { granted in
        DispatchQueue.main.async {
            if granted {
                startServices()
            } else {
                logger.log("DENIED 摄像头权限被拒：请到 系统设置 → 隐私与安全性 → 摄像头 中勾选 CamCapture，或运行 tccutil reset Camera \(kBundleId) 后重开")
                shutdownAndExit(3)
            }
        }
    }
case .denied, .restricted:
    logger.log("DENIED 摄像头权限被拒（status=\(authStatusName(authStatus))）：请到 系统设置 → 隐私与安全性 → 摄像头 中勾选 CamCapture，或运行 tccutil reset Camera \(kBundleId) 后重开")
    shutdownAndExit(3)
@unknown default:
    logger.log("DENIED 摄像头权限状态未知")
    shutdownAndExit(3)
}

app.run()
