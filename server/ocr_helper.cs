using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using Windows.Foundation;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage;
using Windows.Storage.Streams;

namespace ComputerUseOcrHelper
{
    internal static class Program
    {
        private const string Version = "4.1.0";

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer
        {
            MaxJsonLength = 16 * 1024 * 1024
        };

        private static OcrEngine _defaultEngine;
        private static string _defaultEngineLang = "";
        private static readonly Dictionary<string, OcrEngine> _engineCache =
            new Dictionary<string, OcrEngine>(StringComparer.OrdinalIgnoreCase);
        private static byte[] _pixelBuf = new byte[0];

        private static void Main(string[] args)
        {
            Console.InputEncoding = Encoding.UTF8;
            Console.OutputEncoding = Encoding.UTF8;

            InitEngine();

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
                return;
            }

            string stdin = Console.In.ReadToEnd();
            if (string.IsNullOrWhiteSpace(stdin))
            {
                Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                {
                    { "ok", _defaultEngine != null },
                    { "ready", _defaultEngine != null },
                    { "language", _defaultEngineLang },
                    { "available_languages", GetAvailableLanguages() },
                    { "version", Version }
                }));
                return;
            }
            Console.WriteLine(Json.Serialize(HandleRawJson(stdin)));
        }

        private static List<string> GetAvailableLanguages()
        {
            var result = new List<string>();
            try
            {
                IReadOnlyList<Language> langs = OcrEngine.AvailableRecognizerLanguages;
                if (langs != null)
                {
                    foreach (Language l in langs)
                    {
                        if (l != null && !string.IsNullOrEmpty(l.LanguageTag))
                        {
                            result.Add(l.LanguageTag);
                        }
                    }
                }
            }
            catch { }
            return result;
        }

        private static void InitEngine()
        {
            try
            {
                _defaultEngine = OcrEngine.TryCreateFromUserProfileLanguages();
                if (_defaultEngine != null && _defaultEngine.RecognizerLanguage != null)
                {
                    _defaultEngineLang = _defaultEngine.RecognizerLanguage.LanguageTag;
                    _engineCache[_defaultEngineLang] = _defaultEngine;
                    return;
                }
            }
            catch { }

            try
            {
                Language zh = new Language("zh-Hans-CN");
                if (OcrEngine.IsLanguageSupported(zh))
                {
                    _defaultEngine = OcrEngine.TryCreateFromLanguage(zh);
                    if (_defaultEngine != null)
                    {
                        _defaultEngineLang = zh.LanguageTag;
                        _engineCache[_defaultEngineLang] = _defaultEngine;
                        return;
                    }
                }
            }
            catch { }

            try
            {
                IReadOnlyList<Language> langs = OcrEngine.AvailableRecognizerLanguages;
                if (langs != null && langs.Count > 0)
                {
                    _defaultEngine = OcrEngine.TryCreateFromLanguage(langs[0]);
                    if (_defaultEngine != null)
                    {
                        _defaultEngineLang = langs[0].LanguageTag;
                        _engineCache[_defaultEngineLang] = _defaultEngine;
                    }
                }
            }
            catch { }
        }

        private static OcrEngine ResolveEngine(string requestedLang, out string usedLang, out bool fellBack)
        {
            fellBack = false;
            usedLang = _defaultEngineLang;
            if (string.IsNullOrWhiteSpace(requestedLang))
            {
                return _defaultEngine;
            }

            string req = requestedLang.Trim();
            if (string.Equals(req, _defaultEngineLang, StringComparison.OrdinalIgnoreCase))
            {
                return _defaultEngine;
            }

            OcrEngine cached;
            if (_engineCache.TryGetValue(req, out cached) && cached != null)
            {
                usedLang = cached.RecognizerLanguage != null ? cached.RecognizerLanguage.LanguageTag : req;
                return cached;
            }

            try
            {
                Language lang = new Language(req);
                if (OcrEngine.IsLanguageSupported(lang))
                {
                    OcrEngine eng = OcrEngine.TryCreateFromLanguage(lang);
                    if (eng != null)
                    {
                        string tag = eng.RecognizerLanguage != null ? eng.RecognizerLanguage.LanguageTag : lang.LanguageTag;
                        _engineCache[req] = eng;
                        _engineCache[tag] = eng;
                        usedLang = tag;
                        return eng;
                    }
                }
            }
            catch { }

            try
            {
                IReadOnlyList<Language> avail = OcrEngine.AvailableRecognizerLanguages;
                if (avail != null)
                {
                    string reqBase = req.Split('-')[0];
                    foreach (Language l in avail)
                    {
                        if (l == null || string.IsNullOrEmpty(l.LanguageTag)) continue;
                        string tag = l.LanguageTag;
                        if (string.Equals(tag, req, StringComparison.OrdinalIgnoreCase)
                            || tag.StartsWith(req + "-", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(tag.Split('-')[0], reqBase, StringComparison.OrdinalIgnoreCase))
                        {
                            OcrEngine eng = OcrEngine.TryCreateFromLanguage(l);
                            if (eng != null)
                            {
                                _engineCache[req] = eng;
                                _engineCache[tag] = eng;
                                usedLang = tag;
                                return eng;
                            }
                        }
                    }
                }
            }
            catch { }

            fellBack = true;
            usedLang = _defaultEngineLang;
            return _defaultEngine;
        }

        private static T AwaitOp<T>(IAsyncOperation<T> op, int timeoutMs = 5000)
        {
            if (op.Status == AsyncStatus.Started)
            {
                bool completed = false;
                object gate = new object();
                using (System.Threading.ManualResetEventSlim ev = new System.Threading.ManualResetEventSlim(false))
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
                    throw new TimeoutException("WinRT OCR async operation timed out after " + timeoutMs + "ms.");
                }
            }
            return op.GetResults();
        }

        private static Dictionary<string, object> ErrorResult(string msg)
        {
            return new Dictionary<string, object>
            {
                { "ok", false },
                { "error", msg }
            };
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
                    return new Dictionary<string, object>
                    {
                        { "ok", _defaultEngine != null },
                        { "language", _defaultEngineLang },
                        { "available_languages", GetAvailableLanguages() },
                        { "version", Version }
                    };
                }
                if (op == "list_languages")
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", _defaultEngine != null },
                        { "default_language", _defaultEngineLang },
                        { "languages", GetAvailableLanguages() },
                        { "version", Version }
                    };
                }
                if (_defaultEngine == null)
                {
                    return ErrorResult("No Windows.Media.Ocr recognizer language available.");
                }
                string requestedLang = req.ContainsKey("lang") && req["lang"] != null
                    ? Convert.ToString(req["lang"], CultureInfo.InvariantCulture)
                    : "";
                string usedLang;
                bool fellBack;
                OcrEngine engine = ResolveEngine(requestedLang, out usedLang, out fellBack);
                if (engine == null)
                {
                    return ErrorResult("No Windows.Media.Ocr recognizer language available.");
                }
                if (op == "ocr_shm")
                {
                    string shmName = req.ContainsKey("shm") ? Convert.ToString(req["shm"], CultureInfo.InvariantCulture) : "";
                    int width = req.ContainsKey("width") ? Convert.ToInt32(req["width"], CultureInfo.InvariantCulture) : 0;
                    int height = req.ContainsKey("height") ? Convert.ToInt32(req["height"], CultureInfo.InvariantCulture) : 0;
                    int size = req.ContainsKey("size") ? Convert.ToInt32(req["size"], CultureInfo.InvariantCulture) : 0;
                    if (string.IsNullOrWhiteSpace(shmName) || width <= 0 || height <= 0 || size < width * height * 4)
                    {
                        return ErrorResult("Invalid ocr_shm parameters.");
                    }
                    return RunOcrShm(engine, usedLang, requestedLang, fellBack, shmName, width, height, size);
                }
                if (op != "ocr")
                {
                    return ErrorResult("Unsupported op: " + op);
                }
                string path = req.ContainsKey("path") ? Convert.ToString(req["path"], CultureInfo.InvariantCulture) : "";
                if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                {
                    return ErrorResult("Image file not found: " + path);
                }
                return RunOcr(engine, usedLang, requestedLang, fellBack, path);
            }
            catch (Exception ex)
            {
                return ErrorResult(ex.GetType().Name + ": " + ex.Message);
            }
        }

        private static bool IsCjkOrPunct(char c)
        {
            int code = (int)c;
            if (code >= 0x2E80 && code <= 0x9FFF) return true;
            if (code >= 0xF900 && code <= 0xFAFF) return true;
            if (code >= 0xFF00 && code <= 0xFFEF) return true;
            return false;
        }

        private static string JoinWordsSmart(IReadOnlyList<OcrWord> words)
        {
            if (words == null || words.Count == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < words.Count; i++)
            {
                string t = words[i].Text ?? "";
                if (t.Length == 0) continue;
                if (sb.Length > 0)
                {
                    char prev = sb[sb.Length - 1];
                    char next = t[0];
                    if (!IsCjkOrPunct(prev) && !IsCjkOrPunct(next))
                    {
                        sb.Append(' ');
                    }
                }
                sb.Append(t);
            }
            return sb.ToString();
        }

        private static Dictionary<string, object> FormatOcrResult(
            OcrResult res,
            string usedLang,
            string requestedLang,
            bool fellBack,
            int pixelWidth,
            int pixelHeight,
            Stopwatch sw)
        {
            List<Dictionary<string, object>> linesOut = new List<Dictionary<string, object>>();
            IReadOnlyList<OcrLine> lines = res.Lines;
            if (lines != null)
            {
                for (int i = 0; i < lines.Count; i++)
                {
                    OcrLine line = lines[i];
                    IReadOnlyList<OcrWord> words = line.Words;
                    if (words == null || words.Count == 0) continue;

                    double lx0 = double.MaxValue;
                    double ly0 = double.MaxValue;
                    double lx1 = double.MinValue;
                    double ly1 = double.MinValue;
                    List<Dictionary<string, object>> wordsOut = new List<Dictionary<string, object>>();

                    for (int j = 0; j < words.Count; j++)
                    {
                        OcrWord w = words[j];
                        Rect r = w.BoundingRect;
                        int wx0 = (int)Math.Floor(r.X);
                        int wy0 = (int)Math.Floor(r.Y);
                        int wx1 = (int)Math.Ceiling(r.X + r.Width);
                        int wy1 = (int)Math.Ceiling(r.Y + r.Height);

                        if (r.X < lx0) lx0 = r.X;
                        if (r.Y < ly0) ly0 = r.Y;
                        if (r.X + r.Width > lx1) lx1 = r.X + r.Width;
                        if (r.Y + r.Height > ly1) ly1 = r.Y + r.Height;

                        wordsOut.Add(new Dictionary<string, object>
                        {
                            { "text", w.Text ?? "" },
                            { "rect", new[] { wx0, wy0, wx1, wy1 } }
                        });
                    }

                    int ilx0 = (int)Math.Floor(lx0);
                    int ily0 = (int)Math.Floor(ly0);
                    int ilx1 = (int)Math.Ceiling(lx1);
                    int ily1 = (int)Math.Ceiling(ly1);
                    int cx = (int)Math.Round((ilx0 + ilx1) / 2.0);
                    int cy = (int)Math.Round((ily0 + ily1) / 2.0);

                    linesOut.Add(new Dictionary<string, object>
                    {
                        { "index", linesOut.Count + 1 },
                        { "text", JoinWordsSmart(words) },
                        { "rect", new[] { ilx0, ily0, ilx1, ily1 } },
                        { "cx", cx },
                        { "cy", cy },
                        { "words", wordsOut }
                    });
                }
            }

            sw.Stop();
            var result = new Dictionary<string, object>
            {
                { "ok", true },
                { "language", usedLang },
                { "width", pixelWidth },
                { "height", pixelHeight },
                { "elapsed_ms", sw.ElapsedMilliseconds },
                { "lines", linesOut }
            };
            if (!string.IsNullOrWhiteSpace(requestedLang))
            {
                result["requested_language"] = requestedLang.Trim();
            }
            if (fellBack)
            {
                result["requested_lang_fallback"] = true;
            }
            return result;
        }

        private static Dictionary<string, object> RunOcrShm(
            OcrEngine engine,
            string usedLang,
            string requestedLang,
            bool fellBack,
            string shmName,
            int width,
            int height,
            int size)
        {
            Stopwatch sw = Stopwatch.StartNew();
            int expectedBytes = checked(width * height * 4);
            if (_pixelBuf.Length != expectedBytes)
            {
                _pixelBuf = new byte[expectedBytes];
            }

            SoftwareBitmap bmp = null;
            try
            {
                using (MemoryMappedFile mmf = MemoryMappedFile.OpenExisting(shmName, MemoryMappedFileRights.Read))
                using (MemoryMappedViewAccessor accessor = mmf.CreateViewAccessor(0, expectedBytes, MemoryMappedFileAccess.Read))
                {
                    accessor.ReadArray(0, _pixelBuf, 0, expectedBytes);
                }

                using (DataWriter writer = new DataWriter())
                {
                    writer.WriteBytes(_pixelBuf);
                    IBuffer ibuf = writer.DetachBuffer();
                    bmp = SoftwareBitmap.CreateCopyFromBuffer(ibuf, BitmapPixelFormat.Bgra8, width, height, BitmapAlphaMode.Ignore);
                }
                OcrResult res = AwaitOp(engine.RecognizeAsync(bmp));
                return FormatOcrResult(res, usedLang, requestedLang, fellBack, width, height, sw);
            }
            finally
            {
                if (bmp != null)
                {
                    try { bmp.Dispose(); } catch { }
                }
            }
        }

        private static Dictionary<string, object> RunOcr(
            OcrEngine engine,
            string usedLang,
            string requestedLang,
            bool fellBack,
            string path)
        {
            Stopwatch sw = Stopwatch.StartNew();
            IRandomAccessStream stream = null;
            SoftwareBitmap bmp = null;
            try
            {
                StorageFile sf = AwaitOp(StorageFile.GetFileFromPathAsync(Path.GetFullPath(path)));
                stream = AwaitOp(sf.OpenAsync(FileAccessMode.Read));
                BitmapDecoder decoder = AwaitOp(BitmapDecoder.CreateAsync(stream));
                bmp = AwaitOp(decoder.GetSoftwareBitmapAsync());

                OcrResult res = AwaitOp(engine.RecognizeAsync(bmp));
                return FormatOcrResult(res, usedLang, requestedLang, fellBack, bmp.PixelWidth, bmp.PixelHeight, sw);
            }
            finally
            {
                if (bmp != null)
                {
                    try { bmp.Dispose(); } catch { }
                }
                if (stream != null)
                {
                    try { stream.Dispose(); } catch { }
                }
            }
        }
    }
}
