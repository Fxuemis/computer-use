using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Windows.Foundation;
using Windows.Graphics;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace ComputerUseCaptureHelper
{
    internal static class Program
    {
        private const string Version = "4.1.0";
        private const int MaxCachedSessions = 4;
        private const int SessionIdleSeconds = 15;
        private static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new IntPtr(-4);
        private static readonly Guid IID_IDXGIDevice = new Guid("54ec77fa-1377-44e6-8c32-88fd5f44c84c");
        private static readonly Guid IID_IGraphicsCaptureItem = new Guid("79c3f95b-31f7-4ec2-a464-632ef5d30760");

        private const uint D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20;
        private const uint D3D11_SDK_VERSION = 7;
        private const int D3D_DRIVER_TYPE_HARDWARE = 1;
        private const int D3D_DRIVER_TYPE_WARP = 5;

        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("user32.dll")]
        private static extern bool IsWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("d3d11.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern int D3D11CreateDevice(
            IntPtr pAdapter,
            int driverType,
            IntPtr software,
            uint flags,
            IntPtr pFeatureLevels,
            uint featureLevels,
            uint sdkVersion,
            out IntPtr ppDevice,
            out int pFeatureLevel,
            out IntPtr ppImmediateContext);

        [DllImport("d3d11.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern int CreateDirect3D11DeviceFromDXGIDevice(
            IntPtr dxgiDevice,
            out IntPtr graphicsDevice);

        [ComImport]
        [Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IGraphicsCaptureItemInterop
        {
            [PreserveSig]
            int CreateForWindow(IntPtr window, [In] ref Guid riid, out IntPtr result);

            [PreserveSig]
            int CreateForMonitor(IntPtr monitor, [In] ref Guid riid, out IntPtr result);
        }

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer
        {
            MaxJsonLength = 16 * 1024 * 1024
        };

        private sealed class CachedCaptureSession : IDisposable
        {
            public long Hwnd;
            public GraphicsCaptureItem Item;
            public Direct3D11CaptureFramePool FramePool;
            public GraphicsCaptureSession Session;
            public SizeInt32 Size;
            public ManualResetEventSlim FrameReady;
            public TypedEventHandler<GraphicsCaptureItem, object> OnClosed;
            public TypedEventHandler<Direct3D11CaptureFramePool, object> OnFrameArrived;
            public volatile bool Closed;
            public long LastUsedTimestamp;
            public byte[] LastBytes;
            public int LastWidth;
            public int LastHeight;
            public int LastContentWidth;
            public int LastContentHeight;

            public void Dispose()
            {
                Closed = true;
                try
                {
                    if (FramePool != null && OnFrameArrived != null)
                    {
                        FramePool.FrameArrived -= OnFrameArrived;
                    }
                }
                catch { }
                try
                {
                    if (Item != null && OnClosed != null)
                    {
                        Item.Closed -= OnClosed;
                    }
                }
                catch { }
                try { if (Session != null) Session.Dispose(); } catch { }
                try { if (FramePool != null) FramePool.Dispose(); } catch { }
                try { if (FrameReady != null) FrameReady.Dispose(); } catch { }
                Session = null;
                FramePool = null;
                Item = null;
                FrameReady = null;
                LastBytes = null;
            }
        }

        private static IDirect3DDevice _d3dDevice;
        private static byte[] _pixelBuf = new byte[0];
        private static readonly Dictionary<long, CachedCaptureSession> _sessionPool =
            new Dictionary<long, CachedCaptureSession>();
        private static readonly List<long> _sessionOrder = new List<long>();

        private static void Main(string[] args)
        {
            Console.InputEncoding = Encoding.UTF8;
            Console.OutputEncoding = Encoding.UTF8;
            try
            {
                SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            }
            catch
            {
            }

            if (args.Length > 0 && args[0] == "--stdio")
            {
                string line;
                while ((line = Console.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    object result = HandleRawJson(line);
                    Console.WriteLine(Json.Serialize(result));
                    Console.Out.Flush();
                }
                ReleaseDevice();
                return;
            }

            string stdin = Console.In.ReadToEnd();
            if (string.IsNullOrWhiteSpace(stdin))
            {
                bool ready = EnsureDevice() != null;
                Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                {
                    { "ok", ready },
                    { "ready", ready },
                    { "version", Version },
                    { "backend", "wgc" }
                }));
                ReleaseDevice();
                return;
            }
            Console.WriteLine(Json.Serialize(HandleRawJson(stdin)));
            ReleaseDevice();
        }

        private static Dictionary<string, object> ErrorResult(string msg, string code = null)
        {
            var res = new Dictionary<string, object>
            {
                { "ok", false },
                { "error", msg }
            };
            if (!string.IsNullOrEmpty(code))
            {
                res["code"] = code;
            }
            return res;
        }

        private static void PruneExpiredSessions()
        {
            long now = Stopwatch.GetTimestamp();
            long maxAgeTicks = Stopwatch.Frequency * SessionIdleSeconds;
            List<long> staleKeys = new List<long>();
            foreach (var kv in _sessionPool)
            {
                CachedCaptureSession cs = kv.Value;
                IntPtr h = new IntPtr(kv.Key);
                if (cs == null || cs.Closed || !IsWindow(h) || IsIconic(h) || (now - cs.LastUsedTimestamp) > maxAgeTicks)
                {
                    staleKeys.Add(kv.Key);
                }
            }
            for (int i = 0; i < staleKeys.Count; i++)
            {
                CloseSession(staleKeys[i]);
            }
        }

        private static bool CloseSession(long hwndVal)
        {
            _sessionOrder.Remove(hwndVal);
            CachedCaptureSession cs;
            if (_sessionPool.TryGetValue(hwndVal, out cs))
            {
                _sessionPool.Remove(hwndVal);
                if (cs != null) cs.Dispose();
                return true;
            }
            return false;
        }

        private static void CloseAllSessions()
        {
            foreach (var kv in _sessionPool)
            {
                if (kv.Value != null) kv.Value.Dispose();
            }
            _sessionPool.Clear();
            _sessionOrder.Clear();
        }

        private static void TouchSessionLru(long hwndVal, CachedCaptureSession session)
        {
            session.LastUsedTimestamp = Stopwatch.GetTimestamp();
            _sessionOrder.Remove(hwndVal);
            _sessionOrder.Add(hwndVal);
            while (_sessionOrder.Count > MaxCachedSessions)
            {
                long oldest = _sessionOrder[0];
                if (oldest == hwndVal && _sessionOrder.Count == 1) break;
                CloseSession(oldest);
            }
        }

        private static void ReleaseDevice()
        {
            CloseAllSessions();
            IDisposable disp = _d3dDevice as IDisposable;
            _d3dDevice = null;
            if (disp != null)
            {
                try { disp.Dispose(); } catch { }
            }
        }

        private static IDirect3DDevice EnsureDevice()
        {
            if (_d3dDevice != null)
            {
                return _d3dDevice;
            }

            int[] drivers = new[] { D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP };
            for (int i = 0; i < drivers.Length; i++)
            {
                IntPtr d3dPtr = IntPtr.Zero;
                IntPtr ctxPtr = IntPtr.Zero;
                IntPtr dxgiPtr = IntPtr.Zero;
                IntPtr winrtPtr = IntPtr.Zero;
                try
                {
                    int featureLevel;
                    int hr = D3D11CreateDevice(
                        IntPtr.Zero,
                        drivers[i],
                        IntPtr.Zero,
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        IntPtr.Zero,
                        0,
                        D3D11_SDK_VERSION,
                        out d3dPtr,
                        out featureLevel,
                        out ctxPtr);
                    if (hr < 0 || d3dPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    Guid iidDxgi = IID_IDXGIDevice;
                    hr = Marshal.QueryInterface(d3dPtr, ref iidDxgi, out dxgiPtr);
                    if (hr < 0 || dxgiPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    hr = CreateDirect3D11DeviceFromDXGIDevice(dxgiPtr, out winrtPtr);
                    if (hr < 0 || winrtPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    _d3dDevice = Marshal.GetObjectForIUnknown(winrtPtr) as IDirect3DDevice;
                    if (_d3dDevice != null)
                    {
                        return _d3dDevice;
                    }
                }
                catch
                {
                }
                finally
                {
                    if (winrtPtr != IntPtr.Zero) Marshal.Release(winrtPtr);
                    if (dxgiPtr != IntPtr.Zero) Marshal.Release(dxgiPtr);
                    if (ctxPtr != IntPtr.Zero) Marshal.Release(ctxPtr);
                    if (d3dPtr != IntPtr.Zero) Marshal.Release(d3dPtr);
                }
            }
            return null;
        }

        private static GraphicsCaptureItem CreateCaptureItemForWindow(IntPtr hwnd)
        {
            object factory = WindowsRuntimeMarshal.GetActivationFactory(typeof(GraphicsCaptureItem));
            IGraphicsCaptureItemInterop interop = (IGraphicsCaptureItemInterop)factory;
            Guid iid = IID_IGraphicsCaptureItem;
            IntPtr itemPtr = IntPtr.Zero;
            int hr = interop.CreateForWindow(hwnd, ref iid, out itemPtr);
            if (hr < 0 || itemPtr == IntPtr.Zero)
            {
                throw new COMException("IGraphicsCaptureItemInterop.CreateForWindow failed.", hr);
            }
            try
            {
                return Marshal.GetObjectForIUnknown(itemPtr) as GraphicsCaptureItem;
            }
            finally
            {
                Marshal.Release(itemPtr);
            }
        }

        private static T AwaitOp<T>(IAsyncOperation<T> op, int timeoutMs = 5000)
        {
            if (op.Status == AsyncStatus.Started)
            {
                bool completed = false;
                object gate = new object();
                using (ManualResetEventSlim ev = new ManualResetEventSlim(false))
                {
                    bool timedOut = false;
                    op.Completed = delegate(IAsyncOperation<T> asyncInfo, AsyncStatus status)
                    {
                        lock (gate)
                        {
                            if (!timedOut)
                            {
                                try { ev.Set(); } catch { }
                            }
                        }
                    };
                    if (op.Status == AsyncStatus.Started)
                    {
                        completed = ev.Wait(timeoutMs);
                    }
                    else
                    {
                        completed = true;
                    }
                    lock (gate)
                    {
                        if (!completed)
                        {
                            timedOut = true;
                        }
                    }
                }
                if (!completed)
                {
                    try { op.Cancel(); } catch { }
                    throw new TimeoutException("WinRT capture async operation timed out after " + timeoutMs + "ms.");
                }
            }
            return op.GetResults();
        }

        private static Dictionary<string, object> HandleRawJson(string raw)
        {
            try
            {
                Dictionary<string, object> req = Json.Deserialize<Dictionary<string, object>>(raw);
                if (req == null || !req.ContainsKey("op"))
                {
                    return ErrorResult("Missing 'op' field.");
                }
                string op = Convert.ToString(req["op"], CultureInfo.InvariantCulture);
                if (op == "ping")
                {
                    bool supported = false;
                    try
                    {
                        supported = GraphicsCaptureSession.IsSupported();
                    }
                    catch
                    {
                        supported = false;
                    }
                    IDirect3DDevice dev = EnsureDevice();
                    return new Dictionary<string, object>
                    {
                        { "ok", supported && dev != null },
                        { "ready", supported && dev != null },
                        { "supported", supported },
                        { "cached_sessions", _sessionPool.Count },
                        { "version", Version },
                        { "backend", "wgc" }
                    };
                }
                if (op == "close_session")
                {
                    long targetHwnd = req.ContainsKey("hwnd") ? Convert.ToInt64(req["hwnd"], CultureInfo.InvariantCulture) : 0;
                    if (targetHwnd == 0)
                    {
                        int count = _sessionPool.Count;
                        CloseAllSessions();
                        return new Dictionary<string, object>
                        {
                            { "ok", true },
                            { "closed_count", count }
                        };
                    }
                    bool closed = CloseSession(targetHwnd);
                    return new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "closed", closed }
                    };
                }

                if (op != "capture_shm")
                {
                    return ErrorResult("Unsupported op: " + op);
                }

                long hwndVal = req.ContainsKey("hwnd") ? Convert.ToInt64(req["hwnd"], CultureInfo.InvariantCulture) : 0;
                string shmName = req.ContainsKey("shm") ? Convert.ToString(req["shm"], CultureInfo.InvariantCulture) : "";
                int capacity = req.ContainsKey("capacity") ? Convert.ToInt32(req["capacity"], CultureInfo.InvariantCulture) : 0;
                int timeoutMs = req.ContainsKey("timeoutMs") ? Convert.ToInt32(req["timeoutMs"], CultureInfo.InvariantCulture) : 800;

                if (hwndVal == 0 || string.IsNullOrWhiteSpace(shmName) || capacity <= 0)
                {
                    return ErrorResult("Invalid capture_shm parameters.");
                }

                return CaptureWindowToShm(new IntPtr(hwndVal), shmName, capacity, Math.Max(150, Math.Min(timeoutMs, 4000)));
            }
            catch (Exception ex)
            {
                return ErrorResult(ex.GetType().Name + ": " + ex.Message);
            }
        }

        private static Dictionary<string, object> CaptureWindowToShm(IntPtr hwnd, string shmName, int capacity, int timeoutMs)
        {
            Stopwatch sw = Stopwatch.StartNew();
            if (!IsWindow(hwnd))
            {
                return ErrorResult("Target HWND is not a valid window.", "invalid_window");
            }
            if (IsIconic(hwnd))
            {
                return ErrorResult("Target window is minimized.", "window_minimized");
            }

            PruneExpiredSessions();
            long hwndVal = hwnd.ToInt64();

            IDirect3DDevice dev = EnsureDevice();
            if (dev == null)
            {
                return ErrorResult("Failed to initialize D3D11 device for Windows.Graphics.Capture.", "d3d_init_failed");
            }

            Direct3D11CaptureFrame frame = null;
            SoftwareBitmap rawBmp = null;
            SoftwareBitmap bgraBmp = null;
            CachedCaptureSession cached = null;
            bool sessionReused = false;
            bool forceResetOnFailure = false;

            try
            {
                if (_sessionPool.TryGetValue(hwndVal, out cached) && cached != null && !cached.Closed)
                {
                    sessionReused = true;
                }
                else
                {
                    if (cached != null)
                    {
                        CloseSession(hwndVal);
                    }
                    GraphicsCaptureItem item = CreateCaptureItemForWindow(hwnd);
                    if (item == null || item.Size.Width <= 0 || item.Size.Height <= 0)
                    {
                        return ErrorResult("GraphicsCaptureItem size is empty.", "empty_capture_item");
                    }

                    SizeInt32 initSize = item.Size;
                    int preCheckBytes = checked(initSize.Width * initSize.Height * 4);
                    if (preCheckBytes > capacity)
                    {
                        return new Dictionary<string, object>
                        {
                            { "ok", false },
                            { "code", "buffer_too_small" },
                            { "error", "Shared memory capacity is smaller than captured frame." },
                            { "required_bytes", preCheckBytes },
                            { "width", initSize.Width },
                            { "height", initSize.Height }
                        };
                    }

                    cached = new CachedCaptureSession
                    {
                        Hwnd = hwndVal,
                        Item = item,
                        Size = initSize,
                        FrameReady = new ManualResetEventSlim(false),
                        LastUsedTimestamp = Stopwatch.GetTimestamp()
                    };
                    cached.OnClosed = delegate(GraphicsCaptureItem sender, object args)
                    {
                        cached.Closed = true;
                        try { cached.FrameReady.Set(); } catch { }
                    };
                    cached.OnFrameArrived = delegate(Direct3D11CaptureFramePool sender, object args)
                    {
                        try { cached.FrameReady.Set(); } catch { }
                    };
                    item.Closed += cached.OnClosed;
                    cached.FramePool = Direct3D11CaptureFramePool.CreateFreeThreaded(
                        dev,
                        DirectXPixelFormat.B8G8R8A8UIntNormalized,
                        2,
                        initSize);
                    cached.FramePool.FrameArrived += cached.OnFrameArrived;
                    cached.Session = cached.FramePool.CreateCaptureSession(item);
                    try { cached.Session.IsCursorCaptureEnabled = false; } catch { }
                    try { cached.Session.IsBorderRequired = false; } catch { }
                    cached.Session.StartCapture();

                    _sessionPool[hwndVal] = cached;
                    TouchSessionLru(hwndVal, cached);
                }

                TouchSessionLru(hwndVal, cached);

                SizeInt32 itemSize = cached.Item.Size;
                if (itemSize.Width <= 0 || itemSize.Height <= 0)
                {
                    forceResetOnFailure = true;
                    return ErrorResult("GraphicsCaptureItem size became empty.", "empty_capture_item");
                }
                int requiredBytes = checked(itemSize.Width * itemSize.Height * 4);
                if (requiredBytes > capacity)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "buffer_too_small" },
                        { "error", "Shared memory capacity is smaller than captured frame." },
                        { "required_bytes", requiredBytes },
                        { "width", itemSize.Width },
                        { "height", itemSize.Height }
                    };
                }

                if (itemSize.Width != cached.Size.Width || itemSize.Height != cached.Size.Height)
                {
                    cached.FrameReady.Reset();
                    cached.FramePool.Recreate(
                        dev,
                        DirectXPixelFormat.B8G8R8A8UIntNormalized,
                        2,
                        itemSize);
                    cached.Size = itemSize;
                    cached.LastBytes = null;
                    sessionReused = false;
                }

                // Drain queued frames in the 2-buffer pool, keeping only the newest frame.
                Direct3D11CaptureFrame nextFrame;
                while ((nextFrame = cached.FramePool.TryGetNextFrame()) != null)
                {
                    if (frame != null) frame.Dispose();
                    frame = nextFrame;
                }

                if (frame == null)
                {
                    cached.FrameReady.Reset();
                    int waitWindowMs = (sessionReused && cached.LastBytes != null) ? Math.Min(timeoutMs, 75) : timeoutMs;
                    bool signaled = cached.FrameReady.Wait(waitWindowMs);
                    while ((nextFrame = cached.FramePool.TryGetNextFrame()) != null)
                    {
                        if (frame != null) frame.Dispose();
                        frame = nextFrame;
                    }
                    if (frame == null && signaled)
                    {
                        Thread.Sleep(15);
                        while ((nextFrame = cached.FramePool.TryGetNextFrame()) != null)
                        {
                            if (frame != null) frame.Dispose();
                            frame = nextFrame;
                        }
                    }
                }

                if (frame == null && sessionReused && cached.LastBytes != null && !cached.Closed)
                {
                    int cachedBytesLen = cached.LastBytes.Length;
                    if (cachedBytesLen <= capacity)
                    {
                        using (MemoryMappedFile mmf = MemoryMappedFile.OpenExisting(shmName, MemoryMappedFileRights.Write))
                        using (MemoryMappedViewAccessor accessor = mmf.CreateViewAccessor(0, cachedBytesLen, MemoryMappedFileAccess.Write))
                        {
                            accessor.WriteArray(0, cached.LastBytes, 0, cachedBytesLen);
                        }
                        sw.Stop();
                        return new Dictionary<string, object>
                        {
                            { "ok", true },
                            { "width", cached.LastWidth },
                            { "height", cached.LastHeight },
                            { "content_width", cached.LastContentWidth },
                            { "content_height", cached.LastContentHeight },
                            { "bytes", cachedBytesLen },
                            { "session_reused", true },
                            { "frame_cached", true },
                            { "elapsed_ms", sw.ElapsedMilliseconds }
                        };
                    }
                }

                if (frame == null)
                {
                    forceResetOnFailure = true;
                    return ErrorResult("Timed out waiting for WGC frame.", "capture_timeout");
                }

                SizeInt32 contentSize = frame.ContentSize;
                int fw = contentSize.Width > 0 ? contentSize.Width : itemSize.Width;
                int fh = contentSize.Height > 0 ? contentSize.Height : itemSize.Height;

                rawBmp = AwaitOp(SoftwareBitmap.CreateCopyFromSurfaceAsync(frame.Surface));
                if (rawBmp == null)
                {
                    forceResetOnFailure = true;
                    return ErrorResult("SoftwareBitmap.CreateCopyFromSurfaceAsync returned null.", "surface_copy_failed");
                }

                SoftwareBitmap srcBmp = rawBmp;
                if (rawBmp.BitmapPixelFormat != BitmapPixelFormat.Bgra8)
                {
                    bgraBmp = SoftwareBitmap.Convert(rawBmp, BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
                    srcBmp = bgraBmp;
                }

                int bw = srcBmp.PixelWidth;
                int bh = srcBmp.PixelHeight;
                int actualBytes = checked(bw * bh * 4);
                if (actualBytes > capacity)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "buffer_too_small" },
                        { "error", "Shared memory capacity is smaller than frame surface." },
                        { "required_bytes", actualBytes },
                        { "width", bw },
                        { "height", bh }
                    };
                }

                if (_pixelBuf.Length != actualBytes)
                {
                    _pixelBuf = new byte[actualBytes];
                }

                Windows.Storage.Streams.Buffer buf = new Windows.Storage.Streams.Buffer((uint)actualBytes);
                srcBmp.CopyToBuffer(buf);
                using (DataReader reader = DataReader.FromBuffer(buf))
                {
                    reader.ReadBytes(_pixelBuf);
                    using (MemoryMappedFile mmf = MemoryMappedFile.OpenExisting(shmName, MemoryMappedFileRights.Write))
                    using (MemoryMappedViewAccessor accessor = mmf.CreateViewAccessor(0, actualBytes, MemoryMappedFileAccess.Write))
                    {
                        accessor.WriteArray(0, _pixelBuf, 0, actualBytes);
                    }
                }

                if (cached.LastBytes == null || cached.LastBytes.Length != actualBytes)
                {
                    cached.LastBytes = new byte[actualBytes];
                }
                System.Buffer.BlockCopy(_pixelBuf, 0, cached.LastBytes, 0, actualBytes);
                cached.LastWidth = bw;
                cached.LastHeight = bh;
                cached.LastContentWidth = fw;
                cached.LastContentHeight = fh;

                sw.Stop();
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "width", bw },
                    { "height", bh },
                    { "content_width", fw },
                    { "content_height", fh },
                    { "bytes", actualBytes },
                    { "session_reused", sessionReused },
                    { "frame_cached", false },
                    { "elapsed_ms", sw.ElapsedMilliseconds }
                };
            }
            catch (COMException cex)
            {
                forceResetOnFailure = true;
                int hr = cex.ErrorCode;
                if (hr == unchecked((int)0x887A0005) || hr == unchecked((int)0x887A0007) || hr == unchecked((int)0x8007000E))
                {
                    ReleaseDevice();
                }
                return ErrorResult("COMException (0x" + hr.ToString("X8", CultureInfo.InvariantCulture) + "): " + cex.Message, "wgc_com_error");
            }
            catch (Exception ex)
            {
                forceResetOnFailure = true;
                return ErrorResult(ex.GetType().Name + ": " + ex.Message, "wgc_error");
            }
            finally
            {
                if (bgraBmp != null) { try { bgraBmp.Dispose(); } catch { } }
                if (rawBmp != null) { try { rawBmp.Dispose(); } catch { } }
                if (frame != null) { try { frame.Dispose(); } catch { } }
                if (forceResetOnFailure)
                {
                    CloseSession(hwndVal);
                }
            }
        }
    }
}
