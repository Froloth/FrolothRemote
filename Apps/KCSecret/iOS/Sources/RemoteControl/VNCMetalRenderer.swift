import Foundation
import Metal
import MetalKit
import RFBKit
import simd

/// Metal renderer that uploads only dirty RFB rectangles via `MTLTexture.replace(region:...)`
/// and draws the remote framebuffer with aspect-fit, pinch-to-zoom, and pan transforms.
@MainActor
final class VNCMetalRenderer: NSObject, MTKViewDelegate {
    private struct ViewportUniforms {
        var scale: SIMD2<Float>
        var offset: SIMD2<Float>
    }

    private let device: MTLDevice?
    private let commandQueue: MTLCommandQueue?
    private let pipelineState: MTLRenderPipelineState?
    private var texture: MTLTexture?

    weak var mtkView: MTKView?
    var transform = VNCViewportTransform() {
        didSet {
            if oldValue != transform {
                mtkView?.setNeedsDisplay()
            }
        }
    }

    override init() {
        let device = MTLCreateSystemDefaultDevice()
        self.device = device
        self.commandQueue = device?.makeCommandQueue()

        if let device,
           let library = Self.makeShaderLibrary(device: device),
           let vertexFn = library.makeFunction(name: "vncQuadVertex"),
           let fragmentFn = library.makeFunction(name: "vncQuadFragment") {
            let desc = MTLRenderPipelineDescriptor()
            desc.vertexFunction = vertexFn
            desc.fragmentFunction = fragmentFn
            desc.colorAttachments[0].pixelFormat = .bgra8Unorm
            self.pipelineState = try? device.makeRenderPipelineState(descriptor: desc)
        } else {
            self.pipelineState = nil
        }

        super.init()
    }

    private static func makeShaderLibrary(device: MTLDevice) -> MTLLibrary? {
        if let mainLibrary = device.makeDefaultLibrary() {
            return mainLibrary
        }
        return try? device.makeDefaultLibrary(bundle: Bundle(for: VNCMetalRenderer.self))
    }

    func attach(to view: MTKView) {
        self.mtkView = view
        view.device = device
        view.colorPixelFormat = .bgra8Unorm
        view.clearColor = MTLClearColor(red: 0.06, green: 0.06, blue: 0.08, alpha: 1.0)
        view.isPaused = true
        view.enableSetNeedsDisplay = true
        view.framebufferOnly = true
        view.delegate = self
    }

    /// Reallocates the backing Metal texture when the remote framebuffer resizes and uploads full contents.
    func handleResize(width: Int, height: Int, framebuffer: RFBFramebuffer) {
        guard width > 0, height > 0 else {
            texture = nil
            transform.framebufferSize = .zero
            mtkView?.setNeedsDisplay()
            return
        }

        transform.framebufferSize = CGSize(width: width, height: height)
        transform.clamp()

        guard let device else { return }
        if texture == nil || texture?.width != width || texture?.height != height {
            let desc = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm,
                width: width,
                height: height,
                mipmapped: false
            )
            desc.usage = [.shaderRead]
            desc.storageMode = .shared
            texture = device.makeTexture(descriptor: desc)
        }

        uploadDirtyRects([RFBRect(x: 0, y: 0, width: width, height: height)], from: framebuffer)
    }

    /// Uploads only the changed rectangles into the existing `MTLTexture` using `replace(region:...)`.
    func uploadDirtyRects(_ rects: [RFBRect], from framebuffer: RFBFramebuffer) {
        guard !rects.isEmpty else { return }

        let (fbWidth, fbHeight) = framebuffer.size
        guard fbWidth > 0, fbHeight > 0 else { return }

        if texture == nil || texture?.width != fbWidth || texture?.height != fbHeight {
            handleResize(width: fbWidth, height: fbHeight, framebuffer: framebuffer)
            return
        }

        guard let texture else { return }

        framebuffer.withLockedPixels { width, height, baseAddress, bytesPerRow in
            guard let baseAddress, width == texture.width, height == texture.height else { return }

            for rect in rects {
                let x = max(0, min(rect.x, width))
                let y = max(0, min(rect.y, height))
                let maxW = max(0, width - x)
                let maxH = max(0, height - y)
                let w = min(rect.width, maxW)
                let h = min(rect.height, maxH)
                guard w > 0, h > 0 else { continue }

                let offsetBytes = y * bytesPerRow + x * 4
                let region = MTLRegionMake2D(x, y, w, h)
                texture.replace(
                    region: region,
                    mipmapLevel: 0,
                    withBytes: baseAddress.advanced(by: offsetBytes),
                    bytesPerRow: bytesPerRow
                )
            }
        }

        mtkView?.setNeedsDisplay()
    }

    func clearTexture() {
        texture = nil
        transform.framebufferSize = .zero
        mtkView?.setNeedsDisplay()
    }

    // MARK: - MTKViewDelegate

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
        transform.viewSize = view.bounds.size
        transform.clamp()
        view.setNeedsDisplay()
    }

    func draw(in view: MTKView) {
        if transform.viewSize != view.bounds.size {
            transform.viewSize = view.bounds.size
            transform.clamp()
        }

        guard let commandQueue,
              let pipelineState,
              let renderPassDescriptor = view.currentRenderPassDescriptor,
              let drawable = view.currentDrawable,
              let commandBuffer = commandQueue.makeCommandBuffer(),
              let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: renderPassDescriptor) else {
            return
        }

        if let texture {
            let u = transform.metalUniforms()
            var uniforms = ViewportUniforms(scale: u.scale, offset: u.offset)
            encoder.setRenderPipelineState(pipelineState)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<ViewportUniforms>.stride, index: 0)
            encoder.setFragmentTexture(texture, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        }

        encoder.endEncoding()
        commandBuffer.present(drawable)
        commandBuffer.commit()
    }
}
