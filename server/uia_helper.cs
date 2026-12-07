using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Automation;

namespace ComputerUseUiaHelper
{
    internal static class Program
    {
        private const string Version = "4.1.0";
        private const int ActionTimeoutMs = 1500;
        private const int ValueTimeoutMs = 2000;
        private static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new IntPtr(-4);
        private const int MaxTextLength = 4000;
        private const int MaxCachedWindows = 6;
        private const int MaxCachedTokensPerWindow = 500;
        private const int MaxHungActionThreads = 8;
        private static int _hungActionThreads = 0;
        private const uint GW_OWNER = 4;
        private const int GWL_STYLE = -16;
        private const uint WM_COMMAND = 0x0111;
        private const int BN_CLICKED = 0;
        private const int BS_TYPEMASK = 0x0F;
        private const int BS_PUSHBUTTON = 0x00;
        private const int BS_DEFPUSHBUTTON = 0x01;
        private const uint EM_SETSEL = 0x00B1;
        private const uint EM_REPLACESEL = 0x00C2;
        private const int ES_PASSWORD = 0x0020;
        private const int ES_READONLY = 0x0800;
        private const uint WM_HSCROLL = 0x0114;
        private const uint WM_VSCROLL = 0x0115;
        private const int SB_LINEUP = 0;
        private const int SB_LINEDOWN = 1;
        private const int SB_PAGEUP = 2;
        private const int SB_PAGEDOWN = 3;
        private const int SB_ENDSCROLL = 8;

        private static readonly HashSet<string> _win32ScrollClasses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ListBox",
            "Edit",
            "RichEdit20W",
            "RichEdit20A",
            "RICHEDIT50W",
            "SysListView32",
            "SysTreeView32",
            "ComboLBox"
        };

        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("user32.dll")]
        private static extern bool IsChild(IntPtr hWndParent, IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern IntPtr GetParent(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int GetDlgCtrlID(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);

        private static string GetWindowClassName(IntPtr hWnd)
        {
            if (hWnd == IntPtr.Zero) return "";
            try
            {
                var sb = new StringBuilder(128);
                int len = GetClassNameW(hWnd, sb, sb.Capacity);
                return len > 0 ? sb.ToString(0, len) : "";
            }
            catch
            {
                return "";
            }
        }

        private static bool TryGetBackgroundWin32PushButton(
            IntPtr rootHwnd,
            int nativeHwnd,
            out IntPtr btnHwnd,
            out IntPtr parentHwnd,
            out int ctrlId)
        {
            btnHwnd = IntPtr.Zero;
            parentHwnd = IntPtr.Zero;
            ctrlId = 0;
            if (rootHwnd == IntPtr.Zero || nativeHwnd == 0 || nativeHwnd == rootHwnd.ToInt64()) return false;
            try
            {
                if (GetForegroundWindow() == rootHwnd) return false;
                btnHwnd = new IntPtr(nativeHwnd);
                if (!IsChild(rootHwnd, btnHwnd)) return false;
                if (!string.Equals(GetWindowClassName(btnHwnd), "Button", StringComparison.OrdinalIgnoreCase)) return false;
                int btnType = GetWindowLong(btnHwnd, GWL_STYLE) & BS_TYPEMASK;
                if (btnType != BS_PUSHBUTTON && btnType != BS_DEFPUSHBUTTON) return false;
                parentHwnd = GetParent(btnHwnd);
                if (parentHwnd == IntPtr.Zero) return false;
                ctrlId = GetDlgCtrlID(btnHwnd);
                return ctrlId > 0;
            }
            catch
            {
                btnHwnd = IntPtr.Zero;
                parentHwnd = IntPtr.Zero;
                ctrlId = 0;
                return false;
            }
        }

        private static bool TryGetBackgroundWin32Edit(
            IntPtr rootHwnd,
            int nativeHwnd,
            out IntPtr editHwnd)
        {
            editHwnd = IntPtr.Zero;
            if (rootHwnd == IntPtr.Zero || nativeHwnd == 0 || nativeHwnd == rootHwnd.ToInt64()) return false;
            try
            {
                if (GetForegroundWindow() == rootHwnd) return false;
                editHwnd = new IntPtr(nativeHwnd);
                if (!IsChild(rootHwnd, editHwnd)) return false;
                if (!string.Equals(GetWindowClassName(editHwnd), "Edit", StringComparison.OrdinalIgnoreCase)) return false;
                int style = GetWindowLong(editHwnd, GWL_STYLE);
                return (style & (ES_PASSWORD | ES_READONLY)) == 0;
            }
            catch
            {
                editHwnd = IntPtr.Zero;
                return false;
            }
        }

        private static bool TryGetBackgroundWin32Scrollable(
            IntPtr rootHwnd,
            int nativeHwnd,
            out IntPtr scrollHwnd)
        {
            scrollHwnd = IntPtr.Zero;
            if (rootHwnd == IntPtr.Zero || nativeHwnd == 0 || nativeHwnd == rootHwnd.ToInt64()) return false;
            try
            {
                if (GetForegroundWindow() == rootHwnd) return false;
                scrollHwnd = new IntPtr(nativeHwnd);
                if (!IsChild(rootHwnd, scrollHwnd)) return false;
                string cls = GetWindowClassName(scrollHwnd);
                return _win32ScrollClasses.Contains(cls);
            }
            catch
            {
                scrollHwnd = IntPtr.Zero;
                return false;
            }
        }

        private static int ScrollAmountToWin32Code(ScrollAmount amt)
        {
            if (amt == ScrollAmount.SmallDecrement) return SB_LINEUP;
            if (amt == ScrollAmount.SmallIncrement) return SB_LINEDOWN;
            if (amt == ScrollAmount.LargeDecrement) return SB_PAGEUP;
            if (amt == ScrollAmount.LargeIncrement) return SB_PAGEDOWN;
            return -1;
        }

        private static void SendWin32ScrollStep(IntPtr scrollHwnd, ScrollAmount hAmt, ScrollAmount vAmt)
        {
            int hCode = ScrollAmountToWin32Code(hAmt);
            if (hCode >= 0)
            {
                SendMessageW(scrollHwnd, WM_HSCROLL, new IntPtr(hCode), IntPtr.Zero);
                SendMessageW(scrollHwnd, WM_HSCROLL, new IntPtr(SB_ENDSCROLL), IntPtr.Zero);
            }
            int vCode = ScrollAmountToWin32Code(vAmt);
            if (vCode >= 0)
            {
                SendMessageW(scrollHwnd, WM_VSCROLL, new IntPtr(vCode), IntPtr.Zero);
                SendMessageW(scrollHwnd, WM_VSCROLL, new IntPtr(SB_ENDSCROLL), IntPtr.Zero);
            }
        }

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer
        {
            MaxJsonLength = 16 * 1024 * 1024
        };

        private static readonly Dictionary<long, Dictionary<string, AutomationElement>> _elementCache =
            new Dictionary<long, Dictionary<string, AutomationElement>>();
        private static readonly Dictionary<long, Dictionary<string, AutomationElement>> _tokenCache =
            new Dictionary<long, Dictionary<string, AutomationElement>>();
        private static readonly Dictionary<long, List<string>> _tokenOrder =
            new Dictionary<long, List<string>>();
        private static readonly List<long> _elementCacheOrder = new List<long>();

        private static readonly CacheRequest _rootCacheRequest = CreateCacheRequest(TreeScope.Element | TreeScope.Children);
        private static readonly CacheRequest _childrenCacheRequest = CreateCacheRequest(TreeScope.Children);

        private static CacheRequest CreateCacheRequest(TreeScope scope)
        {
            var req = new CacheRequest
            {
                TreeScope = scope,
                TreeFilter = Automation.ControlViewCondition,
                AutomationElementMode = AutomationElementMode.Full
            };
            req.Add(AutomationElement.ControlTypeProperty);
            req.Add(AutomationElement.NameProperty);
            req.Add(AutomationElement.AutomationIdProperty);
            req.Add(AutomationElement.BoundingRectangleProperty);
            req.Add(AutomationElement.IsOffscreenProperty);
            req.Add(AutomationElement.IsEnabledProperty);
            req.Add(AutomationElement.HasKeyboardFocusProperty);
            req.Add(AutomationElement.RuntimeIdProperty);
            req.Add(AutomationElement.NativeWindowHandleProperty);
            req.Add(AutomationElement.IsPasswordProperty);

            req.Add(AutomationElement.IsInvokePatternAvailableProperty);
            req.Add(AutomationElement.IsTogglePatternAvailableProperty);
            req.Add(AutomationElement.IsExpandCollapsePatternAvailableProperty);
            req.Add(AutomationElement.IsValuePatternAvailableProperty);
            req.Add(AutomationElement.IsSelectionItemPatternAvailableProperty);
            req.Add(AutomationElement.IsScrollPatternAvailableProperty);
            req.Add(AutomationElement.IsRangeValuePatternAvailableProperty);

            req.Add(TogglePattern.ToggleStateProperty);
            req.Add(ExpandCollapsePattern.ExpandCollapseStateProperty);
            req.Add(ValuePattern.ValueProperty);
            req.Add(SelectionItemPattern.IsSelectedProperty);
            req.Add(RangeValuePattern.ValueProperty);
            return req;
        }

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
                // Best effort on older Windows builds.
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
                    if (Interlocked.CompareExchange(ref _hungActionThreads, 0, 0) >= MaxHungActionThreads)
                    {
                        break;
                    }
                }
                return;
            }

            string stdin = Console.In.ReadToEnd();
            if (string.IsNullOrWhiteSpace(stdin))
            {
                Console.WriteLine(Json.Serialize(new Dictionary<string, object>
                {
                    { "ok", true },
                    { "ready", true },
                    { "version", Version }
                }));
                return;
            }
            Console.WriteLine(Json.Serialize(HandleRawJson(stdin)));
        }

        private static int[] ParseRuntimeId(Dictionary<string, object> req)
        {
            if (req.ContainsKey("runtimeId"))
            {
                var arr = req["runtimeId"] as System.Collections.ArrayList;
                if (arr != null)
                {
                    return arr.Cast<object>().Select(x => Convert.ToInt32(x, CultureInfo.InvariantCulture)).ToArray();
                }
            }
            return null;
        }

        private static string ParseString(Dictionary<string, object> req, string key, string fallback = "")
        {
            if (req.ContainsKey(key) && req[key] != null)
            {
                return Convert.ToString(req[key], CultureInfo.InvariantCulture) ?? fallback;
            }
            return fallback;
        }

        private static double? ParseNullableDouble(Dictionary<string, object> req, string key)
        {
            if (!req.ContainsKey(key) || req[key] == null) return null;
            return Convert.ToDouble(req[key], CultureInfo.InvariantCulture);
        }

        private static bool ParseBool(Dictionary<string, object> req, string key, bool fallback = false)
        {
            if (!req.ContainsKey(key) || req[key] == null) return fallback;
            return Convert.ToBoolean(req[key], CultureInfo.InvariantCulture);
        }

        private static int ParseInt(Dictionary<string, object> req, string key, int fallback = 0)
        {
            if (!req.ContainsKey(key) || req[key] == null) return fallback;
            return Convert.ToInt32(req[key], CultureInfo.InvariantCulture);
        }

        private static string[] ParseStringArray(Dictionary<string, object> req, string key)
        {
            if (!req.ContainsKey(key) || req[key] == null) return null;
            var arr = req[key] as System.Collections.ArrayList;
            if (arr != null)
            {
                return arr.Cast<object>()
                    .Select(x => Convert.ToString(x, CultureInfo.InvariantCulture))
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .ToArray();
            }
            return null;
        }

        private static readonly Regex DefaultAsciiRiskRegex = new Regex(
            @"\b(delete|remove|erase|destroy|send|submit|pay|purchase|buy|checkout|transfer|install|uninstall|format|reset)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex CamelBoundaryRegex = new Regex(
            @"([a-z0-9])([A-Z])",
            RegexOptions.Compiled);

        private static readonly string[] DefaultCjkRiskKeywords = new[]
        {
            // Simplified Chinese
            "删除", "移除", "发送", "提交", "支付", "付款", "购买", "转账", "安装", "卸载", "格式化", "重置",
            // Traditional Chinese
            "刪除", "發送", "傳送", "送出", "購買", "轉帳", "轉賬", "安裝", "解除安裝", "卸載", "重設", "清除", "抹除", "銷毀",
            // Japanese
            "削除", "消去", "送信", "提出", "支払", "購入", "送金", "振込", "インストール", "アンインストール", "フォーマット", "初期化", "リセット"
        };

        private static string NormalizeForPolicy(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            string nfkc = input.Normalize(NormalizationForm.FormKC);
            var sb = new StringBuilder(nfkc.Length);
            for (int i = 0; i < nfkc.Length; i++)
            {
                char ch = nfkc[i];
                if (CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.Format || ch == '\u180E')
                {
                    continue;
                }
                sb.Append(ch);
            }
            return sb.ToString().Trim();
        }

        private static string SplitIdentifierTokens(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string separated = raw.Replace('_', ' ').Replace('-', ' ').Replace('.', ' ').Replace(':', ' ').Replace('/', ' ');
            return CamelBoundaryRegex.Replace(separated, "$1 $2");
        }

        private static string FindRiskKeywordMatch(string label, string[] extraKeywords)
        {
            string normLabel = NormalizeForPolicy(label);
            if (string.IsNullOrWhiteSpace(normLabel)) return null;
            Match m = DefaultAsciiRiskRegex.Match(normLabel);
            if (m.Success) return m.Value;
            foreach (string kw in DefaultCjkRiskKeywords)
            {
                if (normLabel.IndexOf(kw, StringComparison.Ordinal) >= 0) return kw;
            }
            if (extraKeywords != null)
            {
                foreach (string rawKw in extraKeywords)
                {
                    string kw = NormalizeForPolicy(rawKw);
                    if (string.IsNullOrWhiteSpace(kw)) continue;
                    bool pureAsciiWord = true;
                    for (int i = 0; i < kw.Length; i++)
                    {
                        char ch = kw[i];
                        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'))
                        {
                            pureAsciiWord = false;
                            break;
                        }
                    }
                    if (pureAsciiWord)
                    {
                        if (Regex.IsMatch(normLabel, @"\b" + Regex.Escape(kw) + @"\b", RegexOptions.IgnoreCase))
                        {
                            return kw;
                        }
                    }
                    else if (normLabel.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return kw;
                    }
                }
            }
            return null;
        }

        private static string FindRiskKeywordMatchWithId(string label, string autoId, string[] extraKeywords)
        {
            string matched = FindRiskKeywordMatch(label, extraKeywords);
            if (!string.IsNullOrEmpty(matched)) return matched;
            if (!string.IsNullOrWhiteSpace(autoId))
            {
                return FindRiskKeywordMatch(SplitIdentifierTokens(autoId), extraKeywords);
            }
            return null;
        }

        private static bool RunWithTimeout(Action body, int timeoutMs, out Exception capturedException)
        {
            capturedException = null;
            Exception threadEx = null;
            bool timedOut = false;
            object gate = new object();
            var done = new ManualResetEventSlim(false);
            var thread = new Thread(() =>
            {
                try
                {
                    body();
                }
                catch (Exception ex)
                {
                    threadEx = ex;
                }
                finally
                {
                    lock (gate)
                    {
                        if (!timedOut)
                        {
                            try { done.Set(); } catch { }
                        }
                        else
                        {
                            Interlocked.Decrement(ref _hungActionThreads);
                        }
                    }
                }
            });
            thread.IsBackground = true;
            thread.Start();

            bool completed = done.Wait(timeoutMs);
            lock (gate)
            {
                if (!completed)
                {
                    timedOut = true;
                    Interlocked.Increment(ref _hungActionThreads);
                }
                done.Dispose();
            }
            if (completed)
            {
                capturedException = threadEx;
            }
            return !completed;
        }

        private static bool SafeIsPasswordLive(AutomationElement node)
        {
            if (node == null) return true;
            try
            {
                return node.Current.IsPassword;
            }
            catch
            {
                return true;
            }
        }

        private static bool SafeIsPasswordWithAncestors(AutomationElement node)
        {
            if (SafeIsPasswordLive(node)) return true;
            try
            {
                var walker = TreeWalker.ControlViewWalker;
                AutomationElement cur = node;
                for (int i = 0; i < 2; i++)
                {
                    AutomationElement parent = null;
                    try { parent = walker.GetParent(cur); } catch { break; }
                    if (parent == null) break;
                    string pCt = "Control";
                    try { pCt = SafeControlTypeName(parent.Current.ControlType); } catch { return true; }
                    if (pCt == "Window" || pCt == "Pane" || pCt == "Desktop") break;
                    if (SafeIsPasswordLive(parent)) return true;
                    cur = parent;
                }
            }
            catch
            {
                return true;
            }
            return false;
        }

        private static bool SafeIsPasswordCached(AutomationElement node, string controlType)
        {
            if (node == null) return true;
            try
            {
                object val = node.GetCachedPropertyValue(AutomationElement.IsPasswordProperty, true);
                if (val == null || val == AutomationElement.NotSupported)
                {
                    return controlType == "Edit" || controlType == "Document";
                }
                if (val is bool)
                {
                    return (bool)val;
                }
            }
            catch
            {
                return true;
            }
            return true;
        }

        private static bool TryBoundingRect(AutomationElement el, out Rect rect)
        {
            rect = Rect.Empty;
            if (el == null) return false;
            try
            {
                rect = el.Current.BoundingRectangle;
                return !rect.IsEmpty && !double.IsInfinity(rect.Width) && !double.IsInfinity(rect.Height) && rect.Width >= 1 && rect.Height >= 1;
            }
            catch
            {
                rect = Rect.Empty;
                return false;
            }
        }

        private static int[] RectToArray(Rect rect, bool valid)
        {
            if (!valid) return null;
            return new[]
            {
                (int)Math.Round(rect.Left),
                (int)Math.Round(rect.Top),
                (int)Math.Round(rect.Right),
                (int)Math.Round(rect.Bottom)
            };
        }

        private static Dictionary<string, object> BuildResolvedMetadata(
            string ct,
            string name,
            Rect rect,
            bool hasRect,
            int depth,
            string token)
        {
            return new Dictionary<string, object>
            {
                { "name", name },
                { "control_type", ct },
                { "rect", RectToArray(rect, hasRect) },
                { "ancestor_depth", depth },
                { "token", string.IsNullOrEmpty(token) ? null : token }
            };
        }

        private static Dictionary<string, object> ActionExceptionResult(string opName, Exception ex)
        {
            string exType = ex != null ? ex.GetType().Name : "Exception";
            string exMsg = ex != null ? ex.Message : "Unknown failure";
            return new Dictionary<string, object>
            {
                { "ok", false },
                { "code", "uia_action_exception" },
                { "action_may_have_executed", true },
                { "exception_type", exType },
                { "error", opName + " threw " + exType + ": " + exMsg }
            };
        }

        private static void MarkAsyncOutcome(Dictionary<string, object> res)
        {
            if (res == null) return;
            res["async"] = true;
            res["outcome"] = "uncertain_async";
            res["requires_reobserve"] = true;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> HandleRawJson(string raw)
        {
            try
            {
                var req = Json.Deserialize<Dictionary<string, object>>(raw);
                if (req == null || !req.ContainsKey("op"))
                {
                    return ErrorResult("Missing 'op' field.");
                }
                string op = Convert.ToString(req["op"], CultureInfo.InvariantCulture);
                if (op == "ping")
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "ready", true },
                        { "version", Version }
                    };
                }

                long hwndVal = req.ContainsKey("hwnd") ? Convert.ToInt64(req["hwnd"], CultureInfo.InvariantCulture) : 0;
                if (hwndVal == 0)
                {
                    return ErrorResult("Invalid 'hwnd'.");
                }
                IntPtr hwnd = new IntPtr(hwndVal);

                if (op == "inspect")
                {
                    int maxNodes = req.ContainsKey("maxNodes") ? Convert.ToInt32(req["maxNodes"], CultureInfo.InvariantCulture) : 250;
                    int maxDepth = req.ContainsKey("maxDepth") ? Convert.ToInt32(req["maxDepth"], CultureInfo.InvariantCulture) : 14;
                    return InspectWindow(hwnd, Math.Max(20, Math.Min(maxNodes, 800)), Math.Max(2, Math.Min(maxDepth, 30)));
                }
                if (op == "inspect_point")
                {
                    double? sx = ParseNullableDouble(req, "x");
                    double? sy = ParseNullableDouble(req, "y");
                    if (!sx.HasValue || !sy.HasValue)
                    {
                        return ErrorResult("inspect_point requires numeric x and y coordinates.");
                    }
                    return InspectPoint(hwnd, sx.Value, sy.Value);
                }
                if (op == "inspect_focused")
                {
                    return InspectFocused(hwnd);
                }
                if (op == "action")
                {
                    string action = ParseString(req, "action", "");
                    string value = ParseString(req, "value", "");
                    string token = ParseString(req, "token", "");
                    int[] runtimeId = ParseRuntimeId(req);
                    bool confirmed = ParseBool(req, "confirmed", false);
                    string[] riskKeywords = ParseStringArray(req, "riskKeywords");
                    return PerformAction(hwnd, runtimeId, token, action, value, confirmed, riskKeywords);
                }
                if (op == "smart_click")
                {
                    int[] runtimeId = ParseRuntimeId(req);
                    string token = ParseString(req, "token", "");
                    double? sx = ParseNullableDouble(req, "x");
                    double? sy = ParseNullableDouble(req, "y");
                    bool strict = ParseBool(req, "strict", false);
                    bool confirmed = ParseBool(req, "confirmed", false);
                    string[] riskKeywords = ParseStringArray(req, "riskKeywords");
                    return SmartClick(hwnd, runtimeId, token, sx, sy, strict, confirmed, riskKeywords);
                }
                if (op == "smart_type")
                {
                    int[] runtimeId = ParseRuntimeId(req);
                    string token = ParseString(req, "token", "");
                    double? sx = ParseNullableDouble(req, "x");
                    double? sy = ParseNullableDouble(req, "y");
                    string text = ParseString(req, "text", "");
                    bool clearFirst = ParseBool(req, "clearFirst", false);
                    return SmartType(hwnd, runtimeId, token, sx, sy, text, clearFirst);
                }
                if (op == "smart_scroll")
                {
                    int[] runtimeId = ParseRuntimeId(req);
                    string token = ParseString(req, "token", "");
                    double? sx = ParseNullableDouble(req, "x");
                    double? sy = ParseNullableDouble(req, "y");
                    int scrollX = ParseInt(req, "scrollX", 0);
                    int scrollY = ParseInt(req, "scrollY", 0);
                    return SmartScroll(hwnd, runtimeId, token, sx, sy, scrollX, scrollY);
                }
                return ErrorResult("Unsupported op: " + op);
            }
            catch (Exception ex)
            {
                return ErrorResult(ex.GetType().Name + ": " + ex.Message);
            }
        }

        private static Dictionary<string, object> ErrorResult(string message, string code = null)
        {
            var res = new Dictionary<string, object>
            {
                { "ok", false },
                { "error", message }
            };
            if (!string.IsNullOrEmpty(code))
            {
                res["code"] = code;
            }
            return res;
        }

        private static string RuntimeIdKey(int[] rid)
        {
            if (rid == null || rid.Length == 0) return "";
            return string.Join(",", rid);
        }

        private static string MakeElementToken(long hwndVal, int[] rid)
        {
            string rkey = RuntimeIdKey(rid);
            if (string.IsNullOrEmpty(rkey)) return "";
            string raw = hwndVal.ToString(CultureInfo.InvariantCulture) + ":" + rkey;
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(raw));
                var sb = new StringBuilder(10);
                sb.Append("e_");
                for (int i = 0; i < 4; i++)
                {
                    sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
        }

        private static void StoreWindowElementCache(
            long hwndVal,
            Dictionary<string, AutomationElement> map,
            Dictionary<string, AutomationElement> newTokens)
        {
            _elementCache[hwndVal] = map;

            Dictionary<string, AutomationElement> existingTokens;
            List<string> order;
            if (!_tokenCache.TryGetValue(hwndVal, out existingTokens))
            {
                existingTokens = new Dictionary<string, AutomationElement>();
                _tokenCache[hwndVal] = existingTokens;
            }
            if (!_tokenOrder.TryGetValue(hwndVal, out order))
            {
                order = new List<string>();
                _tokenOrder[hwndVal] = order;
            }

            foreach (var kv in newTokens)
            {
                if (!existingTokens.ContainsKey(kv.Key))
                {
                    order.Add(kv.Key);
                }
                existingTokens[kv.Key] = kv.Value;
            }
            while (order.Count > MaxCachedTokensPerWindow)
            {
                string oldTok = order[0];
                order.RemoveAt(0);
                existingTokens.Remove(oldTok);
            }

            _elementCacheOrder.Remove(hwndVal);
            _elementCacheOrder.Add(hwndVal);
            while (_elementCacheOrder.Count > MaxCachedWindows)
            {
                long oldest = _elementCacheOrder[0];
                _elementCacheOrder.RemoveAt(0);
                _elementCache.Remove(oldest);
                _tokenCache.Remove(oldest);
                _tokenOrder.Remove(oldest);
            }
        }

        private static bool IsLeafControl(string controlType)
        {
            return controlType == "Text"
                || controlType == "Image"
                || controlType == "Separator"
                || controlType == "ScrollBar"
                || controlType == "Thumb"
                || controlType == "ProgressBar";
        }

        private static T SafeCachedProp<T>(AutomationElement node, AutomationProperty prop, T fallback)
        {
            try
            {
                object val = node.GetCachedPropertyValue(prop, true);
                if (val == null || val == AutomationElement.NotSupported)
                {
                    return fallback;
                }
                if (val is T)
                {
                    return (T)val;
                }
            }
            catch
            {
            }
            return fallback;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> InspectWindow(IntPtr hwnd, int maxNodes, int maxDepth)
        {
            AutomationElement root;
            try
            {
                root = AutomationElement.FromHandle(hwnd);
            }
            catch (Exception ex)
            {
                return ErrorResult("Unable to attach UI Automation to window: " + ex.Message);
            }

            if (root == null)
            {
                return ErrorResult("AutomationElement.FromHandle returned null.");
            }

            long hwndVal = hwnd.ToInt64();
            var elements = new List<Dictionary<string, object>>();
            var lines = new List<string>();
            var selectedElements = new List<string>();
            var cachedMap = new Dictionary<string, AutomationElement>();
            var tokenMap = new Dictionary<string, AutomationElement>();
            int visited = 0;
            const int maxVisit = 2500;
            const int maxMs = 1200;
            Stopwatch sw = Stopwatch.StartNew();
            string mode = "cached";

            try
            {
                AutomationElement cachedRoot = root.GetUpdatedCache(_rootCacheRequest);
                WalkTreeCached(hwndVal, cachedRoot, 0, 0, maxDepth, maxNodes, maxVisit, maxMs, sw, elements, lines, selectedElements, cachedMap, tokenMap, ref visited);
            }
            catch
            {
                mode = "fallback";
                elements.Clear();
                lines.Clear();
                selectedElements.Clear();
                cachedMap.Clear();
                tokenMap.Clear();
                visited = 0;
                var walker = TreeWalker.ControlViewWalker;
                WalkTreeUncached(hwndVal, root, 0, 0, maxDepth, maxNodes, maxVisit, maxMs, sw, walker, elements, lines, selectedElements, cachedMap, tokenMap, ref visited);
            }

            StoreWindowElementCache(hwndVal, cachedMap, tokenMap);

            string focusedText = null;
            string selectedText = null;
            string documentText = null;

            if (sw.ElapsedMilliseconds < maxMs)
            {
                try
                {
                    var focused = AutomationElement.FocusedElement;
                    if (focused != null && IsElementInWindow(focused, root, hwndVal))
                    {
                        var fc = focused.Current;
                        string fType = SafeControlTypeName(fc.ControlType);
                        string fName = SafeTruncate(fc.Name ?? "", 140);
                        bool focusedIsPassword = SafeIsPasswordLive(focused);
                        focusedText = string.Format(CultureInfo.InvariantCulture, "{0} \"{1}\" #{2}", fType, fName, fc.AutomationId ?? "");
                        if (focusedIsPassword)
                        {
                            focusedText += " [password]";
                            documentText = "[REDACTED_PASSWORD]";
                            selectedText = null;
                        }
                        else
                        {
                            object tpObj;
                            if (focused.TryGetCurrentPattern(TextPattern.Pattern, out tpObj))
                            {
                                var tp = tpObj as TextPattern;
                                if (tp != null)
                                {
                                    try
                                    {
                                        var sel = tp.GetSelection();
                                        if (sel != null && sel.Length > 0)
                                        {
                                            selectedText = SafeTruncate(string.Join("\n", sel.Select(s => s.GetText(500))), MaxTextLength);
                                        }
                                    }
                                    catch { }
                                    try
                                    {
                                        documentText = SafeTruncate(tp.DocumentRange.GetText(MaxTextLength), MaxTextLength);
                                    }
                                    catch { }
                                }
                            }
                            if (string.IsNullOrEmpty(documentText))
                            {
                                object vpObj;
                                if (focused.TryGetCurrentPattern(ValuePattern.Pattern, out vpObj))
                                {
                                    var vp = vpObj as ValuePattern;
                                    if (vp != null)
                                    {
                                        try { documentText = SafeTruncate(vp.Current.Value ?? "", MaxTextLength); } catch { }
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            sw.Stop();
            return new Dictionary<string, object>
            {
                { "ok", true },
                { "mode", mode },
                { "elapsed_ms", sw.ElapsedMilliseconds },
                { "tree", string.Join("\n", lines) },
                { "elements", elements },
                { "focused_element", focusedText },
                { "selected_elements", selectedElements },
                { "selected_text", string.IsNullOrEmpty(selectedText) ? null : selectedText },
                { "document_text", string.IsNullOrEmpty(documentText) ? null : documentText },
                { "truncated", visited >= maxVisit || elements.Count >= maxNodes || sw.ElapsedMilliseconds >= maxMs }
            };
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void WalkTreeCached(
            long hwndVal,
            AutomationElement node,
            int depth,
            int rawDepth,
            int maxDepth,
            int maxNodes,
            int maxVisit,
            int maxMs,
            Stopwatch sw,
            List<Dictionary<string, object>> elements,
            List<string> lines,
            List<string> selectedElements,
            Dictionary<string, AutomationElement> cachedMap,
            Dictionary<string, AutomationElement> tokenMap,
            ref int visited)
        {
            if (node == null || depth > maxDepth || rawDepth > 28 || elements.Count >= maxNodes || visited >= maxVisit || sw.ElapsedMilliseconds >= maxMs)
            {
                return;
            }
            visited++;

            bool include = false;
            bool skipChildren = false;
            string controlType = "Control";
            try
            {
                bool offscreen = SafeCachedProp(node, AutomationElement.IsOffscreenProperty, false);
                Rect rect = SafeCachedProp(node, AutomationElement.BoundingRectangleProperty, Rect.Empty);
                bool hasRect = !rect.IsEmpty && !double.IsInfinity(rect.Width) && !double.IsInfinity(rect.Height) && rect.Width >= 1 && rect.Height >= 1;
                if (depth == 0 || (!offscreen && hasRect))
                {
                    ControlType ct = SafeCachedProp<ControlType>(node, AutomationElement.ControlTypeProperty, null);
                    controlType = SafeControlTypeName(ct);
                    if (depth >= 1 && controlType == "Document")
                    {
                        skipChildren = true;
                    }
                    else if (depth >= 1 && IsLeafControl(controlType))
                    {
                        skipChildren = true;
                    }

                    string name = SafeTruncate(SafeCachedProp(node, AutomationElement.NameProperty, "") ?? "", 160);
                    string autoId = SafeTruncate(SafeCachedProp(node, AutomationElement.AutomationIdProperty, "") ?? "", 80);
                    bool enabled = SafeCachedProp(node, AutomationElement.IsEnabledProperty, true);
                    bool focused = SafeCachedProp(node, AutomationElement.HasKeyboardFocusProperty, false);
                    bool isPassword = SafeIsPasswordCached(node, controlType);
                    int nativeHwnd = SafeCachedProp(node, AutomationElement.NativeWindowHandleProperty, 0);

                    List<string> patterns;
                    bool isSelected;
                    string stateSummary = DescribeCachedPatternsAndState(node, isPassword, out patterns, out isSelected);

                    if (isSelected && selectedElements.Count < 25)
                    {
                        selectedElements.Add(controlType + " \"" + SafeTruncate(name, 120) + "\"");
                    }

                    if (depth == 0 || !string.IsNullOrWhiteSpace(name) || patterns.Count > 0 || IsMeaningfulControl(controlType))
                    {
                        include = true;
                        int idx = elements.Count + 1;
                        int[] rid = SafeCachedProp<int[]>(node, AutomationElement.RuntimeIdProperty, null);
                        string token = "";
                        if (rid != null && rid.Length > 0)
                        {
                            string rkey = RuntimeIdKey(rid);
                            if (!string.IsNullOrEmpty(rkey))
                            {
                                cachedMap[rkey] = node;
                                token = MakeElementToken(hwndVal, rid);
                                if (!string.IsNullOrEmpty(token))
                                {
                                    tokenMap[token] = node;
                                }
                            }
                        }

                        int l = hasRect ? (int)Math.Round(rect.Left) : 0;
                        int t = hasRect ? (int)Math.Round(rect.Top) : 0;
                        int r = hasRect ? (int)Math.Round(rect.Right) : 0;
                        int b = hasRect ? (int)Math.Round(rect.Bottom) : 0;

                        var info = new Dictionary<string, object>
                        {
                            { "index", idx },
                            { "token", string.IsNullOrEmpty(token) ? null : token },
                            { "control_type", controlType },
                            { "name", name },
                            { "automation_id", autoId },
                            { "native_hwnd", nativeHwnd },
                            { "enabled", enabled },
                            { "focused", focused },
                            { "rect", hasRect ? new[] { l, t, r, b } : null },
                            { "patterns", patterns },
                            { "runtime_id", rid },
                            { "state", stateSummary }
                        };
                        if (isPassword) info["is_password"] = true;
                        elements.Add(info);

                        string indent = new string(' ', depth * 2);
                        var sb = new StringBuilder();
                        sb.Append(indent).Append('[').Append(idx).Append("] ").Append(controlType);
                        if (!string.IsNullOrWhiteSpace(name))
                        {
                            sb.Append(" \"").Append(name.Replace("\r", " ").Replace("\n", " ")).Append('"');
                        }
                        if (!string.IsNullOrWhiteSpace(autoId))
                        {
                            sb.Append(" #").Append(autoId);
                        }
                        if (!string.IsNullOrEmpty(token))
                        {
                            sb.Append(" @").Append(token);
                        }
                        if (hasRect)
                        {
                            sb.AppendFormat(CultureInfo.InvariantCulture, " ({0},{1} {2}x{3})", l, t, r - l, b - t);
                        }
                        if (!enabled) sb.Append(" [disabled]");
                        if (focused) sb.Append(" [focused]");
                        if (isPassword) sb.Append(" [password]");
                        if (!string.IsNullOrEmpty(stateSummary)) sb.Append(" {").Append(stateSummary).Append('}');
                        if (patterns.Count > 0) sb.Append(" <").Append(string.Join(",", patterns)).Append('>');
                        lines.Add(sb.ToString());
                    }
                }
                else
                {
                    skipChildren = true;
                }
            }
            catch
            {
                // Element disappeared or denied read during live walk.
            }

            if (skipChildren || elements.Count >= maxNodes || visited >= maxVisit || sw.ElapsedMilliseconds >= maxMs)
            {
                return;
            }

            AutomationElementCollection children = null;
            try
            {
                if (depth == 0)
                {
                    children = node.CachedChildren;
                }
                else
                {
                    AutomationElement refreshed = node.GetUpdatedCache(_childrenCacheRequest);
                    if (refreshed != null)
                    {
                        children = refreshed.CachedChildren;
                    }
                }
            }
            catch
            {
                children = null;
            }

            if (children == null) return;

            int nextDepth = include ? depth + 1 : depth;
            for (int i = 0; i < children.Count; i++)
            {
                if (elements.Count >= maxNodes || visited >= maxVisit || sw.ElapsedMilliseconds >= maxMs) break;
                WalkTreeCached(hwndVal, children[i], nextDepth, rawDepth + 1, maxDepth, maxNodes, maxVisit, maxMs, sw, elements, lines, selectedElements, cachedMap, tokenMap, ref visited);
            }
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void WalkTreeUncached(
            long hwndVal,
            AutomationElement node,
            int depth,
            int rawDepth,
            int maxDepth,
            int maxNodes,
            int maxVisit,
            int maxMs,
            Stopwatch sw,
            TreeWalker walker,
            List<Dictionary<string, object>> elements,
            List<string> lines,
            List<string> selectedElements,
            Dictionary<string, AutomationElement> cachedMap,
            Dictionary<string, AutomationElement> tokenMap,
            ref int visited)
        {
            if (node == null || depth > maxDepth || rawDepth > 28 || elements.Count >= maxNodes || visited >= maxVisit || sw.ElapsedMilliseconds >= maxMs)
            {
                return;
            }
            visited++;

            bool include = false;
            bool skipChildren = false;
            try
            {
                var cur = node.Current;
                bool offscreen = cur.IsOffscreen;
                Rect rect = cur.BoundingRectangle;
                bool hasRect = !rect.IsEmpty && !double.IsInfinity(rect.Width) && !double.IsInfinity(rect.Height) && rect.Width >= 1 && rect.Height >= 1;
                if (depth == 0 || (!offscreen && hasRect))
                {
                    string controlType = SafeControlTypeName(cur.ControlType);
                    if (depth >= 1 && (controlType == "Document" || IsLeafControl(controlType)))
                    {
                        skipChildren = true;
                    }
                    string name = SafeTruncate(cur.Name ?? "", 160);
                    string autoId = SafeTruncate(cur.AutomationId ?? "", 80);
                    bool isPassword = true;
                    try { isPassword = cur.IsPassword; } catch { isPassword = true; }
                    int nativeHwnd = cur.NativeWindowHandle;
                    List<string> patterns;
                    bool isSelected;
                    string stateSummary = DescribePatternsAndState(node, isPassword, out patterns, out isSelected);

                    if (isSelected && selectedElements.Count < 25)
                    {
                        selectedElements.Add(controlType + " \"" + SafeTruncate(name, 120) + "\"");
                    }

                    if (depth == 0 || !string.IsNullOrWhiteSpace(name) || patterns.Count > 0 || IsMeaningfulControl(controlType))
                    {
                        include = true;
                        int idx = elements.Count + 1;
                        int[] rid = null;
                        string token = "";
                        try { rid = node.GetRuntimeId(); } catch { }
                        if (rid != null && rid.Length > 0)
                        {
                            string rkey = RuntimeIdKey(rid);
                            if (!string.IsNullOrEmpty(rkey))
                            {
                                cachedMap[rkey] = node;
                                token = MakeElementToken(hwndVal, rid);
                                if (!string.IsNullOrEmpty(token))
                                {
                                    tokenMap[token] = node;
                                }
                            }
                        }

                        int l = hasRect ? (int)Math.Round(rect.Left) : 0;
                        int t = hasRect ? (int)Math.Round(rect.Top) : 0;
                        int r = hasRect ? (int)Math.Round(rect.Right) : 0;
                        int b = hasRect ? (int)Math.Round(rect.Bottom) : 0;

                        var info = new Dictionary<string, object>
                        {
                            { "index", idx },
                            { "token", string.IsNullOrEmpty(token) ? null : token },
                            { "control_type", controlType },
                            { "name", name },
                            { "automation_id", autoId },
                            { "native_hwnd", nativeHwnd },
                            { "enabled", cur.IsEnabled },
                            { "focused", cur.HasKeyboardFocus },
                            { "rect", hasRect ? new[] { l, t, r, b } : null },
                            { "patterns", patterns },
                            { "runtime_id", rid },
                            { "state", stateSummary }
                        };
                        if (isPassword) info["is_password"] = true;
                        elements.Add(info);

                        string indent = new string(' ', depth * 2);
                        var sb = new StringBuilder();
                        sb.Append(indent).Append('[').Append(idx).Append("] ").Append(controlType);
                        if (!string.IsNullOrWhiteSpace(name))
                        {
                            sb.Append(" \"").Append(name.Replace("\r", " ").Replace("\n", " ")).Append('"');
                        }
                        if (!string.IsNullOrWhiteSpace(autoId))
                        {
                            sb.Append(" #").Append(autoId);
                        }
                        if (!string.IsNullOrEmpty(token))
                        {
                            sb.Append(" @").Append(token);
                        }
                        if (hasRect)
                        {
                            sb.AppendFormat(CultureInfo.InvariantCulture, " ({0},{1} {2}x{3})", l, t, r - l, b - t);
                        }
                        if (!cur.IsEnabled) sb.Append(" [disabled]");
                        if (cur.HasKeyboardFocus) sb.Append(" [focused]");
                        if (isPassword) sb.Append(" [password]");
                        if (!string.IsNullOrEmpty(stateSummary)) sb.Append(" {").Append(stateSummary).Append('}');
                        if (patterns.Count > 0) sb.Append(" <").Append(string.Join(",", patterns)).Append('>');
                        lines.Add(sb.ToString());
                    }
                }
            }
            catch
            {
                // Element disappeared or denied read during live walk.
            }

            if (skipChildren || elements.Count >= maxNodes || visited >= maxVisit || sw.ElapsedMilliseconds >= maxMs) return;

            AutomationElement child = null;
            try { child = walker.GetFirstChild(node); } catch { child = null; }
            while (child != null && elements.Count < maxNodes && visited < maxVisit && sw.ElapsedMilliseconds < maxMs)
            {
                WalkTreeUncached(hwndVal, child, include ? depth + 1 : depth, rawDepth + 1, maxDepth, maxNodes, maxVisit, maxMs, sw, walker, elements, lines, selectedElements, cachedMap, tokenMap, ref visited);
                try { child = walker.GetNextSibling(child); } catch { break; }
            }
        }

        private static bool IsElementAlive(AutomationElement el)
        {
            if (el == null) return false;
            try
            {
                var _ = el.Current.ControlType;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsHwndInTargetOrOwned(IntPtr targetRootHwnd, long hwndVal, int candidateNh)
        {
            if (candidateNh == 0) return false;
            if ((long)candidateNh == hwndVal) return true;
            IntPtr cand = new IntPtr(candidateNh);
            if (cand == targetRootHwnd) return true;
            try
            {
                if (IsChild(targetRootHwnd, cand)) return true;
            }
            catch { }
            try
            {
                IntPtr owner = GetWindow(cand, GW_OWNER);
                for (int hop = 0; hop < 8 && owner != IntPtr.Zero; hop++)
                {
                    if (owner == targetRootHwnd || owner.ToInt64() == hwndVal) return true;
                    try
                    {
                        if (IsChild(targetRootHwnd, owner)) return true;
                    }
                    catch { }
                    owner = GetWindow(owner, GW_OWNER);
                }
            }
            catch { }
            return false;
        }

        private static bool IsElementInWindow(AutomationElement el, AutomationElement root, long hwndVal)
        {
            if (el == null) return false;
            IntPtr targetRootHwnd = new IntPtr(hwndVal);
            try
            {
                int elNh = 0;
                try { elNh = el.Current.NativeWindowHandle; } catch { }
                if (IsHwndInTargetOrOwned(targetRootHwnd, hwndVal, elNh))
                {
                    return true;
                }
            }
            catch { }

            try
            {
                var walker = TreeWalker.RawViewWalker;
                AutomationElement cur = el;
                for (int i = 0; i < 32 && cur != null; i++)
                {
                    if (root != null)
                    {
                        try
                        {
                            if (Automation.Compare(cur, root)) return true;
                        }
                        catch { }
                    }
                    int nh = 0;
                    try { nh = cur.Current.NativeWindowHandle; } catch { }
                    if (IsHwndInTargetOrOwned(targetRootHwnd, hwndVal, nh))
                    {
                        return true;
                    }
                    cur = walker.GetParent(cur);
                }
            }
            catch { }
            return false;
        }

        private static int NearestNativeHwnd(AutomationElement el, long fallbackHwnd)
        {
            if (el == null) return (int)fallbackHwnd;
            try
            {
                var walker = TreeWalker.RawViewWalker;
                AutomationElement cur = el;
                for (int i = 0; i < 6 && cur != null; i++)
                {
                    int nh = 0;
                    try { nh = cur.Current.NativeWindowHandle; } catch { }
                    if (nh != 0) return nh;
                    cur = walker.GetParent(cur);
                }
            }
            catch { }
            return (int)fallbackHwnd;
        }

        private static string TryTokenForElement(long hwndVal, AutomationElement el)
        {
            if (el == null) return "";
            try
            {
                int[] rid = el.GetRuntimeId();
                return MakeElementToken(hwndVal, rid);
            }
            catch
            {
                return "";
            }
        }

        private static AutomationElement FindByToken(AutomationElement root, long hwndVal, string targetToken)
        {
            if (root == null || string.IsNullOrEmpty(targetToken)) return null;
            var walker = TreeWalker.ControlViewWalker;
            int visited = 0;
            const int maxVisit = 4000;
            Stopwatch sw = Stopwatch.StartNew();
            var stack = new Stack<AutomationElement>();
            stack.Push(root);
            while (stack.Count > 0 && visited < maxVisit && sw.ElapsedMilliseconds < 1500)
            {
                AutomationElement cur = stack.Pop();
                visited++;
                try
                {
                    int[] rid = cur.GetRuntimeId();
                    if (MakeElementToken(hwndVal, rid) == targetToken)
                    {
                        return cur;
                    }
                }
                catch { }

                try
                {
                    var children = new List<AutomationElement>();
                    AutomationElement ch = walker.GetFirstChild(cur);
                    while (ch != null)
                    {
                        children.Add(ch);
                        ch = walker.GetNextSibling(ch);
                    }
                    for (int i = children.Count - 1; i >= 0; i--)
                    {
                        stack.Push(children[i]);
                    }
                }
                catch { }
            }
            return null;
        }

        private static AutomationElement FindSmallestElementAtPointInCache(long hwndVal, double sx, double sy)
        {
            Dictionary<string, AutomationElement> winMap;
            if (!_elementCache.TryGetValue(hwndVal, out winMap) || winMap == null || winMap.Count == 0)
            {
                return null;
            }
            AutomationElement best = null;
            double bestArea = double.MaxValue;
            foreach (var el in winMap.Values)
            {
                try
                {
                    var cur = el.Current;
                    if (cur.IsOffscreen || !cur.IsEnabled) continue;
                    Rect r = cur.BoundingRectangle;
                    if (r.IsEmpty || double.IsInfinity(r.Width) || double.IsInfinity(r.Height) || r.Width < 1 || r.Height < 1) continue;
                    if (sx >= r.Left && sx <= r.Right && sy >= r.Top && sy <= r.Bottom)
                    {
                        double area = r.Width * r.Height;
                        if (area < bestArea)
                        {
                            bestArea = area;
                            best = el;
                        }
                    }
                }
                catch { }
            }
            return best;
        }

        private static AutomationElement FindSmallestElementAtPointWalk(AutomationElement root, double sx, double sy)
        {
            if (root == null) return null;
            var walker = TreeWalker.ControlViewWalker;
            AutomationElement best = null;
            double bestArea = double.MaxValue;
            int visited = 0;
            const int maxVisit = 1500;
            Stopwatch sw = Stopwatch.StartNew();
            var stack = new Stack<AutomationElement>();
            stack.Push(root);

            while (stack.Count > 0 && visited < maxVisit && sw.ElapsedMilliseconds < 600)
            {
                AutomationElement cur = stack.Pop();
                visited++;
                bool descend = false;
                try
                {
                    var curProps = cur.Current;
                    Rect r = curProps.BoundingRectangle;
                    bool hasRect = !r.IsEmpty && !double.IsInfinity(r.Width) && !double.IsInfinity(r.Height) && r.Width >= 1 && r.Height >= 1;
                    if (!hasRect)
                    {
                        descend = true;
                    }
                    else if (!curProps.IsOffscreen && sx >= r.Left && sx <= r.Right && sy >= r.Top && sy <= r.Bottom)
                    {
                        descend = true;
                        if (curProps.IsEnabled)
                        {
                            double area = r.Width * r.Height;
                            if (area <= bestArea)
                            {
                                bestArea = area;
                                best = cur;
                            }
                        }
                    }
                }
                catch
                {
                    descend = false;
                }

                if (!descend) continue;

                try
                {
                    var children = new List<AutomationElement>();
                    AutomationElement ch = walker.GetFirstChild(cur);
                    while (ch != null)
                    {
                        children.Add(ch);
                        ch = walker.GetNextSibling(ch);
                    }
                    for (int i = children.Count - 1; i >= 0; i--)
                    {
                        stack.Push(children[i]);
                    }
                }
                catch { }
            }
            return best;
        }

        private static AutomationElement ResolveElementOccludedSafe(
            IntPtr hwnd,
            int[] runtimeId,
            string token,
            double? sx,
            double? sy,
            out AutomationElement root)
        {
            long hwndVal = hwnd.ToInt64();
            root = null;

            // Priority 1: token cache
            if (!string.IsNullOrEmpty(token))
            {
                Dictionary<string, AutomationElement> tokMap;
                AutomationElement tokEl;
                if (_tokenCache.TryGetValue(hwndVal, out tokMap) && tokMap.TryGetValue(token, out tokEl))
                {
                    if (IsElementAlive(tokEl))
                    {
                        return tokEl;
                    }
                }
            }

            // Priority 2: runtimeId cache
            if (runtimeId != null && runtimeId.Length > 0)
            {
                string rkey = RuntimeIdKey(runtimeId);
                Dictionary<string, AutomationElement> winMap;
                AutomationElement cachedEl;
                if (!string.IsNullOrEmpty(rkey) && _elementCache.TryGetValue(hwndVal, out winMap) && winMap.TryGetValue(rkey, out cachedEl))
                {
                    if (IsElementAlive(cachedEl))
                    {
                        return cachedEl;
                    }
                }
            }

            try { root = AutomationElement.FromHandle(hwnd); } catch { root = null; }

            // Fallback live lookup by token or runtimeId
            if (!string.IsNullOrEmpty(token) && root != null)
            {
                var found = FindByToken(root, hwndVal, token);
                if (found != null) return found;
            }
            if (runtimeId != null && runtimeId.Length > 0 && root != null)
            {
                var found = FindByRuntimeId(root, runtimeId);
                if (found != null) return found;
            }

            // Priority 3: screen coordinates (occluded-safe)
            if (sx.HasValue && sy.HasValue && root != null)
            {
                try
                {
                    var ptEl = AutomationElement.FromPoint(new Point(sx.Value, sy.Value));
                    if (ptEl != null && IsElementInWindow(ptEl, root, hwndVal))
                    {
                        Rect rootRect = root.Current.BoundingRectangle;
                        Rect ptRect = ptEl.Current.BoundingRectangle;
                        if (rootRect.IsEmpty || ptRect.IsEmpty ||
                            (ptRect.Left >= rootRect.Left - 12 && ptRect.Top >= rootRect.Top - 12 &&
                             ptRect.Right <= rootRect.Right + 12 && ptRect.Bottom <= rootRect.Bottom + 12))
                        {
                            return ptEl;
                        }
                    }
                }
                catch { }

                var cachedPt = FindSmallestElementAtPointInCache(hwndVal, sx.Value, sy.Value);
                if (cachedPt != null) return cachedPt;

                var walkedPt = FindSmallestElementAtPointWalk(root, sx.Value, sy.Value);
                if (walkedPt != null) return walkedPt;
            }

            return null;
        }

        private static bool ShouldAllowAncestorClimb(
            Rect targetRect,
            bool hasTargetRect,
            string targetCt,
            Rect ancRect,
            bool hasAncRect,
            string ancCt)
        {
            if (ancCt == "Window" || ancCt == "Pane" || ancCt == "Document"
                || ancCt == "ToolBar" || ancCt == "MenuBar" || ancCt == "ScrollBar"
                || ancCt == "StatusBar" || ancCt == "TitleBar" || ancCt == "List"
                || ancCt == "Tree" || ancCt == "Table" || ancCt == "DataGrid"
                || ancCt == "Tab" || ancCt == "Menu")
            {
                return false;
            }

            bool innerLabel = targetCt == "Text" || targetCt == "Image";
            bool clickableWrapper = ancCt == "Button" || ancCt == "CheckBox" || ancCt == "RadioButton"
                || ancCt == "MenuItem" || ancCt == "TabItem" || ancCt == "SplitButton"
                || ancCt == "Hyperlink" || ancCt == "ListItem" || ancCt == "TreeItem";

            if (!hasTargetRect || !hasAncRect)
            {
                return innerLabel && clickableWrapper;
            }

            if (targetRect.Left < ancRect.Left - 8 || targetRect.Top < ancRect.Top - 8
                || targetRect.Right > ancRect.Right + 8 || targetRect.Bottom > ancRect.Bottom + 8)
            {
                return false;
            }

            if (innerLabel && clickableWrapper)
            {
                bool rowType = ancCt == "ListItem" || ancCt == "TreeItem" || ancCt == "MenuItem";
                double maxW = rowType ? Math.Max(targetRect.Width * 8.0 + 120, 650) : Math.Max(targetRect.Width * 4.0 + 80, 360);
                double maxH = Math.Max(targetRect.Height * 4.5 + 24, 120);
                return ancRect.Width <= maxW && ancRect.Height <= maxH;
            }

            double tArea = targetRect.Width * targetRect.Height;
            double aArea = ancRect.Width * ancRect.Height;
            return ancRect.Width <= targetRect.Width * 1.5 + 24
                && ancRect.Height <= targetRect.Height * 1.5 + 24
                && aArea <= Math.Max(tArea * 3.0, tArea + 2400);
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> InspectPoint(IntPtr hwnd, double sx, double sy)
        {
            long hwndVal = hwnd.ToInt64();
            AutomationElement root;
            AutomationElement el = ResolveElementOccludedSafe(hwnd, null, "", sx, sy, out root);
            if (el == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "found", false },
                    { "native_hwnd", (int)hwndVal }
                };
            }

            string ct = "Control";
            string name = "";
            string autoId = "";
            bool isPassword = SafeIsPasswordWithAncestors(el);
            bool enabled = true;
            try
            {
                var c = el.Current;
                ct = SafeControlTypeName(c.ControlType);
                name = SafeTruncate(c.Name ?? "", 160);
                autoId = SafeTruncate(c.AutomationId ?? "", 80);
                enabled = c.IsEnabled;
            }
            catch { }

            Rect rect;
            bool hasRect = TryBoundingRect(el, out rect);
            int nhwnd = NearestNativeHwnd(el, hwndVal);
            string tok = TryTokenForElement(hwndVal, el);
            List<string> patterns;
            bool isSelected;
            DescribePatternsAndState(el, isPassword, out patterns, out isSelected);

            int ancestorDepth = 0;
            bool leafClickable = patterns.Contains("Invoke") || patterns.Contains("Toggle")
                || patterns.Contains("Select") || patterns.Contains("ExpandCollapse")
                || ct == "Button" || ct == "SplitButton" || ct == "MenuItem" || ct == "Hyperlink"
                || ct == "CheckBox" || ct == "RadioButton";
            if (!leafClickable || (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(autoId)))
            {
                var walker = TreeWalker.ControlViewWalker;
                AutomationElement cur = el;
                for (int depth = 1; depth <= 4; depth++)
                {
                    AutomationElement parent = null;
                    try { parent = walker.GetParent(cur); } catch { break; }
                    if (parent == null) break;
                    cur = parent;

                    string ancCt = "Control";
                    string ancName = "";
                    string ancAutoId = "";
                    try
                    {
                        var ac = cur.Current;
                        ancCt = SafeControlTypeName(ac.ControlType);
                        ancName = SafeTruncate(ac.Name ?? "", 160);
                        ancAutoId = SafeTruncate(ac.AutomationId ?? "", 80);
                    }
                    catch { break; }

                    Rect ancRect;
                    bool hasAncRect = TryBoundingRect(cur, out ancRect);
                    if (!ShouldAllowAncestorClimb(rect, hasRect, ct, ancRect, hasAncRect, ancCt))
                    {
                        break;
                    }

                    object pObj;
                    bool ancClickable = TryPattern(cur, InvokePattern.Pattern, out pObj)
                        || TryPattern(cur, TogglePattern.Pattern, out pObj)
                        || TryPattern(cur, SelectionItemPattern.Pattern, out pObj)
                        || TryPattern(cur, ExpandCollapsePattern.Pattern, out pObj)
                        || ancCt == "Button" || ancCt == "SplitButton" || ancCt == "MenuItem"
                        || ancCt == "Hyperlink" || ancCt == "CheckBox" || ancCt == "RadioButton";
                    if (ancClickable)
                    {
                        if (string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(ancName))
                        {
                            name = ancName;
                        }
                        if (!string.IsNullOrWhiteSpace(ancAutoId))
                        {
                            autoId = ancAutoId;
                        }
                        if (ct == "Image" || ct == "Text" || ct == "Control" || ct == "Custom")
                        {
                            ct = ancCt;
                        }
                        string ancTok = TryTokenForElement(hwndVal, cur);
                        if (!string.IsNullOrEmpty(ancTok))
                        {
                            tok = ancTok;
                        }
                        ancestorDepth = depth;
                        break;
                    }
                }
            }

            return new Dictionary<string, object>
            {
                { "ok", true },
                { "found", true },
                { "control_type", ct },
                { "name", name },
                { "automation_id", autoId },
                { "is_password", isPassword },
                { "enabled", enabled },
                { "native_hwnd", nhwnd },
                { "token", string.IsNullOrEmpty(tok) ? null : tok },
                { "rect", RectToArray(rect, hasRect) },
                { "patterns", patterns },
                { "ancestor_depth", ancestorDepth }
            };
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> InspectFocused(IntPtr hwnd)
        {
            long hwndVal = hwnd.ToInt64();
            AutomationElement root = AutomationElement.FromHandle(hwnd);
            if (root == null)
            {
                return ErrorResult("Window AutomationElement not found.");
            }
            AutomationElement focused = null;
            try
            {
                focused = AutomationElement.FocusedElement;
            }
            catch
            {
                return ErrorResult("Could not query AutomationElement.FocusedElement.");
            }
            if (focused == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "found", false },
                    { "global_focused_is_password", false },
                    { "native_hwnd", (int)hwndVal }
                };
            }
            bool globalPw = SafeIsPasswordWithAncestors(focused);
            if (!IsElementInWindow(focused, root, hwndVal))
            {
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "found", false },
                    { "global_focused_is_password", globalPw },
                    { "native_hwnd", NearestNativeHwnd(focused, hwndVal) }
                };
            }

            string ct = "Control";
            string name = "";
            string autoId = "";
            bool isPassword = globalPw;
            bool enabled = true;
            try
            {
                var c = focused.Current;
                ct = SafeControlTypeName(c.ControlType);
                name = SafeTruncate(c.Name ?? "", 160);
                autoId = SafeTruncate(c.AutomationId ?? "", 80);
                enabled = c.IsEnabled;
            }
            catch { }

            Rect rect;
            bool hasRect = TryBoundingRect(focused, out rect);
            int nhwnd = NearestNativeHwnd(focused, hwndVal);
            string tok = TryTokenForElement(hwndVal, focused);
            List<string> patterns;
            bool isSelected;
            DescribePatternsAndState(focused, isPassword, out patterns, out isSelected);

            return new Dictionary<string, object>
            {
                { "ok", true },
                { "found", true },
                { "control_type", ct },
                { "name", name },
                { "automation_id", autoId },
                { "is_password", isPassword },
                { "global_focused_is_password", isPassword },
                { "enabled", enabled },
                { "native_hwnd", nhwnd },
                { "token", string.IsNullOrEmpty(tok) ? null : tok },
                { "rect", RectToArray(rect, hasRect) },
                { "patterns", patterns }
            };
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> SmartClick(
            IntPtr hwnd,
            int[] runtimeId,
            string token,
            double? sx,
            double? sy,
            bool strict,
            bool confirmed,
            string[] riskKeywords)
        {
            long hwndVal = hwnd.ToInt64();
            AutomationElement root;
            AutomationElement target = ResolveElementOccludedSafe(hwnd, runtimeId, token, sx, sy, out root);
            if (target == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "no_uia_element" },
                    { "error", "Could not resolve UIA element in window." },
                    { "native_hwnd", (int)hwndVal }
                };
            }

            string targetCt = "Control";
            string targetName = "";
            string targetAutoId = "";
            try
            {
                var tc = target.Current;
                targetCt = SafeControlTypeName(tc.ControlType);
                targetName = SafeTruncate(tc.Name ?? "", 140);
                targetAutoId = SafeTruncate(tc.AutomationId ?? "", 80);
            }
            catch { }
            Rect targetRect;
            bool hasTargetRect = TryBoundingRect(target, out targetRect);

            var walker = TreeWalker.ControlViewWalker;
            AutomationElement cur = target;
            for (int depth = 0; depth <= 4 && cur != null; depth++)
            {
                if (depth > 0 && strict)
                {
                    break;
                }

                string ct = "Control";
                string name = "";
                string autoId = "";
                bool enabled = true;
                try
                {
                    var c = cur.Current;
                    ct = SafeControlTypeName(c.ControlType);
                    name = SafeTruncate(c.Name ?? "", 140);
                    autoId = SafeTruncate(c.AutomationId ?? "", 80);
                    enabled = c.IsEnabled;
                }
                catch { break; }

                Rect curRect;
                bool hasCurRect = TryBoundingRect(cur, out curRect);

                if (depth > 0 && !ShouldAllowAncestorClimb(targetRect, hasTargetRect, targetCt, curRect, hasCurRect, ct))
                {
                    break;
                }

                string curTok = TryTokenForElement(hwndVal, cur);
                int nhwnd = NearestNativeHwnd(cur, hwndVal);
                var resolvedMeta = BuildResolvedMetadata(ct, name, curRect, hasCurRect, depth, curTok);

                if (!enabled)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "element_disabled" },
                        { "error", "Target UIA element is disabled." },
                        { "control_type", ct },
                        { "name", name },
                        { "native_hwnd", nhwnd },
                        { "resolved", resolvedMeta }
                    };
                }

                object pObj;
                bool hasInvoke = TryPattern(cur, InvokePattern.Pattern, out pObj);
                object toggleObj = null;
                bool hasToggle = !hasInvoke && TryPattern(cur, TogglePattern.Pattern, out toggleObj);
                object selectObj = null;
                bool hasSelect = !hasInvoke && !hasToggle && TryPattern(cur, SelectionItemPattern.Pattern, out selectObj);
                object expandObj = null;
                bool hasExpand = !hasInvoke && !hasToggle && !hasSelect && TryPattern(cur, ExpandCollapsePattern.Pattern, out expandObj);

                if (hasInvoke || hasToggle || hasSelect || hasExpand)
                {
                    if (!confirmed)
                    {
                        string riskLabel = !string.IsNullOrEmpty(name) ? name : targetName;
                        string riskAutoId = !string.IsNullOrEmpty(autoId) ? autoId : targetAutoId;
                        string matchedKw = FindRiskKeywordMatchWithId(riskLabel, riskAutoId, riskKeywords);
                        if (!string.IsNullOrEmpty(matchedKw))
                        {
                            string displayLabel = !string.IsNullOrEmpty(riskLabel) ? riskLabel : ("automation_id:" + riskAutoId);
                            return new Dictionary<string, object>
                            {
                                { "ok", false },
                                { "code", "confirmation_required" },
                                { "error", "High-risk UI action requires explicit user confirmation (confirmed=true)." },
                                { "matched_keyword", matchedKw },
                                { "target_label", displayLabel },
                                { "control_type", ct },
                                { "name", name },
                                { "automation_id", riskAutoId },
                                { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                                { "native_hwnd", nhwnd },
                                { "resolved", resolvedMeta }
                            };
                        }
                    }
                }

                if (hasInvoke)
                {
                    var inv = (InvokePattern)pObj;
                    IntPtr bgBtnHwnd, bgParentHwnd;
                    int bgCtrlId;
                    bool useBgWin32Cmd = TryGetBackgroundWin32PushButton(hwnd, nhwnd, out bgBtnHwnd, out bgParentHwnd, out bgCtrlId);
                    string clickChannel = useBgWin32Cmd ? "uia_win32_command" : "uia_invoke";
                    Exception actionEx;
                    bool isAsync = useBgWin32Cmd
                        ? RunWithTimeout(
                            () => SendMessageW(bgParentHwnd, WM_COMMAND, new IntPtr((BN_CLICKED << 16) | (bgCtrlId & 0xFFFF)), bgBtnHwnd),
                            ActionTimeoutMs,
                            out actionEx)
                        : RunWithTimeout(() => inv.Invoke(), ActionTimeoutMs, out actionEx);
                    if (actionEx != null)
                    {
                        return ActionExceptionResult(useBgWin32Cmd ? "Win32 WM_COMMAND" : "UIA Invoke", actionEx);
                    }
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "channel", clickChannel },
                        { "control_type", ct },
                        { "name", name },
                        { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                        { "native_hwnd", nhwnd },
                        { "ancestor_depth", depth },
                        { "resolved", resolvedMeta }
                    };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (hasToggle)
                {
                    var tp = (TogglePattern)toggleObj;
                    Exception actionEx;
                    bool isAsync = RunWithTimeout(() => tp.Toggle(), ActionTimeoutMs, out actionEx);
                    if (actionEx != null)
                    {
                        return ActionExceptionResult("UIA Toggle", actionEx);
                    }
                    string st = "";
                    if (!isAsync)
                    {
                        try { st = tp.Current.ToggleState.ToString(); } catch { }
                    }
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "channel", "uia_toggle" },
                        { "state", st },
                        { "control_type", ct },
                        { "name", name },
                        { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                        { "native_hwnd", nhwnd },
                        { "ancestor_depth", depth },
                        { "resolved", resolvedMeta }
                    };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (hasSelect)
                {
                    var sip = (SelectionItemPattern)selectObj;
                    Exception actionEx;
                    bool isAsync = RunWithTimeout(() => sip.Select(), ActionTimeoutMs, out actionEx);
                    if (actionEx != null)
                    {
                        return ActionExceptionResult("UIA Select", actionEx);
                    }
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "channel", "uia_select" },
                        { "control_type", ct },
                        { "name", name },
                        { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                        { "native_hwnd", nhwnd },
                        { "ancestor_depth", depth },
                        { "resolved", resolvedMeta }
                    };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (hasExpand)
                {
                    var ec = (ExpandCollapsePattern)expandObj;
                    Exception actionEx;
                    bool isAsync = RunWithTimeout(() =>
                    {
                        var beforeState = ec.Current.ExpandCollapseState;
                        if (beforeState == ExpandCollapseState.Collapsed)
                        {
                            ec.Expand();
                        }
                        else
                        {
                            ec.Collapse();
                        }
                    }, ActionTimeoutMs, out actionEx);
                    if (actionEx != null)
                    {
                        return ActionExceptionResult("UIA ExpandCollapse", actionEx);
                    }
                    string afterState = "";
                    if (!isAsync)
                    {
                        try { afterState = ec.Current.ExpandCollapseState.ToString(); } catch { }
                    }
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "channel", "uia_expand_collapse" },
                        { "state", afterState },
                        { "control_type", ct },
                        { "name", name },
                        { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                        { "native_hwnd", nhwnd },
                        { "ancestor_depth", depth },
                        { "resolved", resolvedMeta }
                    };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }

                try { cur = walker.GetParent(cur); } catch { break; }
            }

            string tTok = TryTokenForElement(hwndVal, target);
            return new Dictionary<string, object>
            {
                { "ok", false },
                { "code", "no_uia_click_pattern" },
                { "error", strict ? "Target UIA element exposes no click pattern (strict=true)." : "Target UIA element and qualifying ancestors expose no click pattern." },
                { "control_type", targetCt },
                { "name", targetName },
                { "native_hwnd", NearestNativeHwnd(target, hwndVal) },
                { "resolved", BuildResolvedMetadata(targetCt, targetName, targetRect, hasTargetRect, 0, tTok) }
            };
        }

        private static AutomationElement FindFirstEditableDescendant(AutomationElement root)
        {
            if (root == null) return null;
            var walker = TreeWalker.ControlViewWalker;
            int visited = 0;
            const int maxVisit = 800;
            Stopwatch sw = Stopwatch.StartNew();
            var stack = new Stack<AutomationElement>();
            stack.Push(root);
            AutomationElement fallbackDoc = null;

            while (stack.Count > 0 && visited < maxVisit && sw.ElapsedMilliseconds < 400)
            {
                AutomationElement cur = stack.Pop();
                visited++;
                try
                {
                    var c = cur.Current;
                    if (!c.IsOffscreen && c.IsEnabled)
                    {
                        string ct = SafeControlTypeName(c.ControlType);
                        if (ct == "Edit")
                        {
                            return cur;
                        }
                        if (fallbackDoc == null && ct == "Document")
                        {
                            object vp;
                            if (cur.TryGetCurrentPattern(ValuePattern.Pattern, out vp))
                            {
                                fallbackDoc = cur;
                            }
                        }
                    }
                }
                catch { }

                try
                {
                    var children = new List<AutomationElement>();
                    AutomationElement ch = walker.GetFirstChild(cur);
                    while (ch != null)
                    {
                        children.Add(ch);
                        ch = walker.GetNextSibling(ch);
                    }
                    for (int i = children.Count - 1; i >= 0; i--)
                    {
                        stack.Push(children[i]);
                    }
                }
                catch { }
            }
            return fallbackDoc;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> SmartType(
            IntPtr hwnd,
            int[] runtimeId,
            string token,
            double? sx,
            double? sy,
            string text,
            bool clearFirst)
        {
            long hwndVal = hwnd.ToInt64();
            AutomationElement root;
            AutomationElement target = null;

            if ((runtimeId != null && runtimeId.Length > 0) || !string.IsNullOrEmpty(token) || (sx.HasValue && sy.HasValue))
            {
                target = ResolveElementOccludedSafe(hwnd, runtimeId, token, sx, sy, out root);
            }
            else
            {
                try { root = AutomationElement.FromHandle(hwnd); } catch { root = null; }
                try
                {
                    var focused = AutomationElement.FocusedElement;
                    if (focused != null && IsElementInWindow(focused, root, hwndVal))
                    {
                        object vpCheck;
                        if (focused.TryGetCurrentPattern(ValuePattern.Pattern, out vpCheck))
                        {
                            target = focused;
                        }
                    }
                }
                catch { }
                if (target == null && root != null)
                {
                    target = FindFirstEditableDescendant(root);
                }
            }

            if (target == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "no_uia_value_pattern" },
                    { "error", "No editable UIA element resolved." },
                    { "native_hwnd", (int)hwndVal }
                };
            }

            string ct = "Control";
            string name = "";
            bool enabled = true;
            try
            {
                var c = target.Current;
                ct = SafeControlTypeName(c.ControlType);
                name = SafeTruncate(c.Name ?? "", 140);
                enabled = c.IsEnabled;
            }
            catch { }

            int nhwnd = NearestNativeHwnd(target, hwndVal);
            string curTok = TryTokenForElement(hwndVal, target);

            if (!enabled)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "element_disabled" },
                    { "error", "Target UIA element is disabled." },
                    { "control_type", ct },
                    { "name", name },
                    { "native_hwnd", nhwnd }
                };
            }

            if (SafeIsPasswordWithAncestors(target))
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "password_field_blocked" },
                    { "error", "Refusing to inspect or type into a password input field." },
                    { "control_type", ct },
                    { "name", name },
                    { "native_hwnd", nhwnd }
                };
            }

            object vpObj;
            if (!TryPattern(target, ValuePattern.Pattern, out vpObj))
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "no_uia_value_pattern" },
                    { "error", "Target element does not support UIA ValuePattern." },
                    { "control_type", ct },
                    { "name", name },
                    { "native_hwnd", nhwnd }
                };
            }

            var vp = (ValuePattern)vpObj;
            if (vp.Current.IsReadOnly)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "value_read_only" },
                    { "error", "Target element ValuePattern is read-only." },
                    { "control_type", ct },
                    { "name", name },
                    { "native_hwnd", nhwnd }
                };
            }

            string newValue = text ?? "";
            if (!clearFirst)
            {
                string existing = vp.Current.Value ?? "";
                if (existing.Length > 20000)
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "code", "value_too_long" },
                        { "error", "Existing ValuePattern text exceeds 20000 characters." },
                        { "control_type", ct },
                        { "name", name },
                        { "native_hwnd", nhwnd }
                    };
                }
                newValue = existing + newValue;
            }

            IntPtr bgEditHwnd;
            bool useBgWin32Edit = TryGetBackgroundWin32Edit(hwnd, nhwnd, out bgEditHwnd);
            string typeChannel = useBgWin32Edit ? "uia_win32_edit" : "uia_value";
            Exception setValEx;
            bool isAsyncVal = useBgWin32Edit
                ? RunWithTimeout(() =>
                {
                    SendMessageW(bgEditHwnd, EM_SETSEL, IntPtr.Zero, new IntPtr(-1));
                    SendMessageW(bgEditHwnd, EM_REPLACESEL, new IntPtr(1), newValue);
                }, ValueTimeoutMs, out setValEx)
                : RunWithTimeout(() => vp.SetValue(newValue), ValueTimeoutMs, out setValEx);
            if (setValEx != null)
            {
                return ActionExceptionResult(useBgWin32Edit ? "Win32 EM_REPLACESEL" : "UIA ValuePattern.SetValue", setValEx);
            }
            var typeRes = new Dictionary<string, object>
            {
                { "ok", true },
                { "channel", typeChannel },
                { "control_type", ct },
                { "name", name },
                { "token", string.IsNullOrEmpty(curTok) ? null : curTok },
                { "native_hwnd", nhwnd },
                { "value_length", newValue.Length }
            };
            if (isAsyncVal) MarkAsyncOutcome(typeRes);
            return typeRes;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Dictionary<string, object> SmartScroll(
            IntPtr hwnd,
            int[] runtimeId,
            string token,
            double? sx,
            double? sy,
            int scrollX,
            int scrollY)
        {
            long hwndVal = hwnd.ToInt64();
            AutomationElement root;
            AutomationElement target = ResolveElementOccludedSafe(hwnd, runtimeId, token, sx, sy, out root);
            if (target == null)
            {
                target = root;
            }
            if (target == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "no_uia_scroll_pattern" },
                    { "error", "Window AutomationElement not found." },
                    { "native_hwnd", (int)hwndVal }
                };
            }

            bool needV = scrollY != 0;
            bool needH = scrollX != 0;
            var walker = TreeWalker.ControlViewWalker;
            AutomationElement cur = target;
            AutomationElement scrollEl = null;
            ScrollPattern sp = null;

            for (int depth = 0; depth <= 8 && cur != null; depth++)
            {
                object spObj;
                if (TryPattern(cur, ScrollPattern.Pattern, out spObj))
                {
                    var cand = (ScrollPattern)spObj;
                    try
                    {
                        bool vOk = !needV || cand.Current.VerticallyScrollable;
                        bool hOk = !needH || cand.Current.HorizontallyScrollable;
                        if (vOk && hOk)
                        {
                            sp = cand;
                            scrollEl = cur;
                            break;
                        }
                    }
                    catch { }
                }
                try { cur = walker.GetParent(cur); } catch { break; }
            }

            if (sp == null || scrollEl == null)
            {
                return new Dictionary<string, object>
                {
                    { "ok", false },
                    { "code", "no_uia_scroll_pattern" },
                    { "error", "No matching UIA ScrollPattern found." },
                    { "native_hwnd", NearestNativeHwnd(target, hwndVal) }
                };
            }

            ScrollAmount vAmt = ScrollAmount.NoAmount;
            int vSteps = 0;
            if (scrollY != 0)
            {
                bool large = Math.Abs(scrollY) >= 480;
                if (scrollY > 0) vAmt = large ? ScrollAmount.LargeIncrement : ScrollAmount.SmallIncrement;
                else vAmt = large ? ScrollAmount.LargeDecrement : ScrollAmount.SmallDecrement;
                vSteps = large ? Math.Min(6, Math.Max(1, Math.Abs(scrollY) / 480)) : Math.Min(6, Math.Max(1, (Math.Abs(scrollY) + 119) / 120));
            }

            ScrollAmount hAmt = ScrollAmount.NoAmount;
            int hSteps = 0;
            if (scrollX != 0)
            {
                bool large = Math.Abs(scrollX) >= 480;
                if (scrollX > 0) hAmt = large ? ScrollAmount.LargeIncrement : ScrollAmount.SmallIncrement;
                else hAmt = large ? ScrollAmount.LargeDecrement : ScrollAmount.SmallDecrement;
                hSteps = large ? Math.Min(6, Math.Max(1, Math.Abs(scrollX) / 480)) : Math.Min(6, Math.Max(1, (Math.Abs(scrollX) + 119) / 120));
            }

            int totalSteps = Math.Max(vSteps, hSteps);
            int scrollNhwnd = NearestNativeHwnd(scrollEl, hwndVal);
            IntPtr bgScrollHwnd;
            bool useBgWin32Scroll = TryGetBackgroundWin32Scrollable(hwnd, scrollNhwnd, out bgScrollHwnd);
            string scrollChannel = useBgWin32Scroll ? "uia_win32_scroll" : "uia_scroll";
            Exception scrollEx;
            bool isAsyncScroll;
            if (useBgWin32Scroll)
            {
                isAsyncScroll = RunWithTimeout(() =>
                {
                    for (int i = 0; i < totalSteps; i++)
                    {
                        SendWin32ScrollStep(
                            bgScrollHwnd,
                            i < hSteps ? hAmt : ScrollAmount.NoAmount,
                            i < vSteps ? vAmt : ScrollAmount.NoAmount);
                    }
                }, ActionTimeoutMs, out scrollEx);
            }
            else
            {
                isAsyncScroll = RunWithTimeout(() =>
                {
                    for (int i = 0; i < totalSteps; i++)
                    {
                        sp.Scroll(i < hSteps ? hAmt : ScrollAmount.NoAmount, i < vSteps ? vAmt : ScrollAmount.NoAmount);
                    }
                }, ActionTimeoutMs, out scrollEx);
            }
            if (scrollEx != null)
            {
                return ActionExceptionResult(useBgWin32Scroll ? "Win32 WM_VSCROLL/WM_HSCROLL" : "UIA ScrollPattern.Scroll", scrollEx);
            }

            string sCt = "Control";
            try { sCt = SafeControlTypeName(scrollEl.Current.ControlType); } catch { }
            string sTok = TryTokenForElement(hwndVal, scrollEl);

            var scrollRes = new Dictionary<string, object>
            {
                { "ok", true },
                { "channel", scrollChannel },
                { "steps", totalSteps },
                { "control_type", sCt },
                { "token", string.IsNullOrEmpty(sTok) ? null : sTok },
                { "native_hwnd", scrollNhwnd }
            };
            if (isAsyncScroll) MarkAsyncOutcome(scrollRes);
            return scrollRes;
        }

        private static Dictionary<string, object> PerformAction(
            IntPtr hwnd,
            int[] runtimeId,
            string token,
            string action,
            string value,
            bool confirmed,
            string[] riskKeywords)
        {
            if ((runtimeId == null || runtimeId.Length == 0) && string.IsNullOrEmpty(token))
            {
                return ErrorResult("Missing element runtimeId or token.");
            }

            long hwndVal = hwnd.ToInt64();
            AutomationElement target = null;
            if (!string.IsNullOrEmpty(token))
            {
                Dictionary<string, AutomationElement> tokMap;
                AutomationElement cachedTokEl;
                if (_tokenCache.TryGetValue(hwndVal, out tokMap) && tokMap.TryGetValue(token, out cachedTokEl))
                {
                    target = cachedTokEl;
                }
            }

            if (target == null && runtimeId != null && runtimeId.Length > 0)
            {
                string rkey = RuntimeIdKey(runtimeId);
                Dictionary<string, AutomationElement> winMap;
                AutomationElement cachedEl;
                if (!string.IsNullOrEmpty(rkey) && _elementCache.TryGetValue(hwndVal, out winMap) && winMap.TryGetValue(rkey, out cachedEl))
                {
                    target = cachedEl;
                }
            }

            Dictionary<string, object> res = null;
            if (target != null)
            {
                try
                {
                    res = ExecuteActionOnElement(hwnd, target, action, value, confirmed, riskKeywords);
                }
                catch (ElementNotAvailableException)
                {
                    target = null;
                }
                catch (InvalidOperationException)
                {
                    target = null;
                }
            }

            if (target == null)
            {
                AutomationElement root = AutomationElement.FromHandle(hwnd);
                if (root == null) return ErrorResult("Window AutomationElement not found.");
                if (!string.IsNullOrEmpty(token))
                {
                    target = FindByToken(root, hwndVal, token);
                }
                if (target == null && runtimeId != null && runtimeId.Length > 0)
                {
                    target = FindByRuntimeId(root, runtimeId);
                }
                if (target == null)
                {
                    return ErrorResult("Target element could not be resolved in current window state; refresh state with get_window_state.");
                }
                res = ExecuteActionOnElement(hwnd, target, action, value, confirmed, riskKeywords);
            }

            return res;
        }

        private static Dictionary<string, object> ExecuteActionOnElement(
            IntPtr hwnd,
            AutomationElement target,
            string action,
            string value,
            bool confirmed,
            string[] riskKeywords)
        {
            string normalized = (action ?? "").Trim().ToLowerInvariant().Replace("-", "_").Replace(" ", "_");
            try
            {
                if (normalized == "focus")
                {
                    target.SetFocus();
                    return new Dictionary<string, object> { { "ok", true }, { "action", "focus" } };
                }

                if (normalized == "set_value")
                {
                    if (SafeIsPasswordLive(target))
                    {
                        return ErrorResult("Refusing to set value on a password input field.", "password_field_blocked");
                    }
                    var vp = (ValuePattern)target.GetCurrentPattern(ValuePattern.Pattern);
                    if (vp.Current.IsReadOnly) return ErrorResult("Target element ValuePattern is read-only.", "value_read_only");
                    string setStr = value ?? "";
                    IntPtr bgEditHwnd;
                    bool useBgWin32Edit = TryGetBackgroundWin32Edit(hwnd, NearestNativeHwnd(target, hwnd.ToInt64()), out bgEditHwnd);
                    Exception valEx;
                    bool isAsyncVal = useBgWin32Edit
                        ? RunWithTimeout(() =>
                        {
                            SendMessageW(bgEditHwnd, EM_SETSEL, IntPtr.Zero, new IntPtr(-1));
                            SendMessageW(bgEditHwnd, EM_REPLACESEL, new IntPtr(1), setStr);
                        }, ValueTimeoutMs, out valEx)
                        : RunWithTimeout(() => vp.SetValue(setStr), ValueTimeoutMs, out valEx);
                    if (valEx != null) return ActionExceptionResult(useBgWin32Edit ? "Win32 EM_REPLACESEL" : "UIA ValuePattern.SetValue", valEx);
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "action", "set_value" },
                        { "channel", useBgWin32Edit ? "uia_win32_edit" : "uia_value" }
                    };
                    if (isAsyncVal) MarkAsyncOutcome(res);
                    return res;
                }

                if (normalized == "invoke" || normalized == "toggle" || normalized == "expand"
                    || normalized == "collapse" || normalized == "select")
                {
                    if (!confirmed)
                    {
                        string elName = "";
                        string elCt = "Control";
                        string elAutoId = "";
                        try
                        {
                            var c = target.Current;
                            elName = SafeTruncate(c.Name ?? "", 140);
                            elCt = SafeControlTypeName(c.ControlType);
                            elAutoId = SafeTruncate(c.AutomationId ?? "", 80);
                        }
                        catch { }
                        string matchedKw = FindRiskKeywordMatchWithId(elName, elAutoId, riskKeywords);
                        if (!string.IsNullOrEmpty(matchedKw))
                        {
                            string displayLabel = !string.IsNullOrEmpty(elName) ? elName : ("automation_id:" + elAutoId);
                            return new Dictionary<string, object>
                            {
                                { "ok", false },
                                { "code", "confirmation_required" },
                                { "error", "High-risk UI action requires explicit user confirmation (confirmed=true)." },
                                { "matched_keyword", matchedKw },
                                { "target_label", displayLabel },
                                { "control_type", elCt },
                                { "name", elName },
                                { "automation_id", elAutoId }
                            };
                        }
                    }
                }

                if (normalized == "invoke")
                {
                    var p = (InvokePattern)target.GetCurrentPattern(InvokePattern.Pattern);
                    IntPtr bgBtnHwnd, bgParentHwnd;
                    int bgCtrlId;
                    int nhwnd = NearestNativeHwnd(target, hwnd.ToInt64());
                    bool useBgWin32Cmd = TryGetBackgroundWin32PushButton(hwnd, nhwnd, out bgBtnHwnd, out bgParentHwnd, out bgCtrlId);
                    Exception ex;
                    bool isAsync = useBgWin32Cmd
                        ? RunWithTimeout(
                            () => SendMessageW(bgParentHwnd, WM_COMMAND, new IntPtr((BN_CLICKED << 16) | (bgCtrlId & 0xFFFF)), bgBtnHwnd),
                            ActionTimeoutMs,
                            out ex)
                        : RunWithTimeout(() => p.Invoke(), ActionTimeoutMs, out ex);
                    if (ex != null) return ActionExceptionResult(useBgWin32Cmd ? "Win32 WM_COMMAND" : "UIA Invoke", ex);
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "action", "invoke" },
                        { "channel", useBgWin32Cmd ? "uia_win32_command" : "uia_invoke" }
                    };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (normalized == "toggle")
                {
                    var p = (TogglePattern)target.GetCurrentPattern(TogglePattern.Pattern);
                    Exception ex;
                    bool isAsync = RunWithTimeout(() => p.Toggle(), ActionTimeoutMs, out ex);
                    if (ex != null) return ActionExceptionResult("UIA Toggle", ex);
                    var res = new Dictionary<string, object> { { "ok", true }, { "action", "toggle" } };
                    if (isAsync)
                    {
                        MarkAsyncOutcome(res);
                    }
                    else
                    {
                        res["state"] = p.Current.ToggleState.ToString();
                    }
                    return res;
                }
                if (normalized == "expand")
                {
                    var p = (ExpandCollapsePattern)target.GetCurrentPattern(ExpandCollapsePattern.Pattern);
                    Exception ex;
                    bool isAsync = RunWithTimeout(() => p.Expand(), ActionTimeoutMs, out ex);
                    if (ex != null) return ActionExceptionResult("UIA Expand", ex);
                    var res = new Dictionary<string, object> { { "ok", true }, { "action", "expand" } };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (normalized == "collapse")
                {
                    var p = (ExpandCollapsePattern)target.GetCurrentPattern(ExpandCollapsePattern.Pattern);
                    Exception ex;
                    bool isAsync = RunWithTimeout(() => p.Collapse(), ActionTimeoutMs, out ex);
                    if (ex != null) return ActionExceptionResult("UIA Collapse", ex);
                    var res = new Dictionary<string, object> { { "ok", true }, { "action", "collapse" } };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (normalized == "select")
                {
                    var p = (SelectionItemPattern)target.GetCurrentPattern(SelectionItemPattern.Pattern);
                    Exception ex;
                    bool isAsync = RunWithTimeout(() => p.Select(), ActionTimeoutMs, out ex);
                    if (ex != null) return ActionExceptionResult("UIA Select", ex);
                    var res = new Dictionary<string, object> { { "ok", true }, { "action", "select" } };
                    if (isAsync) MarkAsyncOutcome(res);
                    return res;
                }
                if (normalized == "set_range_value")
                {
                    var p = (RangeValuePattern)target.GetCurrentPattern(RangeValuePattern.Pattern);
                    if (p.Current.IsReadOnly) return ErrorResult("Target element RangeValuePattern is read-only.", "value_read_only");
                    double num;
                    if (!double.TryParse(value ?? "", NumberStyles.Float, CultureInfo.InvariantCulture, out num))
                    {
                        return ErrorResult("Invalid numeric value for set_range_value: " + value, "invalid_value");
                    }
                    double clamped = Math.Max(p.Current.Minimum, Math.Min(p.Current.Maximum, num));
                    try
                    {
                        p.SetValue(clamped);
                    }
                    catch (Exception rEx)
                    {
                        return ActionExceptionResult("UIA RangeValuePattern.SetValue", rEx);
                    }
                    return new Dictionary<string, object> { { "ok", true }, { "action", "set_range_value" }, { "value", clamped } };
                }
                if (normalized == "scroll_up" || normalized == "scroll_down" || normalized == "scroll_left" || normalized == "scroll_right")
                {
                    var p = (ScrollPattern)target.GetCurrentPattern(ScrollPattern.Pattern);
                    ScrollAmount hAmt = ScrollAmount.NoAmount;
                    ScrollAmount vAmt = ScrollAmount.NoAmount;
                    if (normalized == "scroll_up") vAmt = ScrollAmount.SmallDecrement;
                    else if (normalized == "scroll_down") vAmt = ScrollAmount.SmallIncrement;
                    else if (normalized == "scroll_left") hAmt = ScrollAmount.SmallDecrement;
                    else if (normalized == "scroll_right") hAmt = ScrollAmount.SmallIncrement;
                    IntPtr bgScrollHwnd;
                    bool useBgWin32Scroll = TryGetBackgroundWin32Scrollable(hwnd, NearestNativeHwnd(target, hwnd.ToInt64()), out bgScrollHwnd);
                    Exception sEx;
                    bool isAsyncScroll = useBgWin32Scroll
                        ? RunWithTimeout(() => SendWin32ScrollStep(bgScrollHwnd, hAmt, vAmt), ActionTimeoutMs, out sEx)
                        : RunWithTimeout(() => p.Scroll(hAmt, vAmt), ActionTimeoutMs, out sEx);
                    if (sEx != null)
                    {
                        return ActionExceptionResult(useBgWin32Scroll ? "Win32 WM_VSCROLL/WM_HSCROLL" : "UIA ScrollPattern.Scroll", sEx);
                    }
                    var res = new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "action", normalized },
                        { "channel", useBgWin32Scroll ? "uia_win32_scroll" : "uia_scroll" }
                    };
                    if (isAsyncScroll) MarkAsyncOutcome(res);
                    return res;
                }
                if (normalized == "raise")
                {
                    target.SetFocus();
                    return new Dictionary<string, object> { { "ok", true }, { "action", "raise" } };
                }
                return ErrorResult("Unsupported action: " + action, "unsupported_action");
            }
            catch (ElementNotAvailableException)
            {
                throw;
            }
            catch (InvalidOperationException ex)
            {
                return ErrorResult("Action '" + action + "' is not supported by this element: " + ex.Message, "unsupported_action");
            }
            catch (Exception ex)
            {
                return ErrorResult(ex.GetType().Name + ": " + ex.Message);
            }
        }

        private static AutomationElement FindByRuntimeId(AutomationElement root, int[] targetId)
        {
            var walker = TreeWalker.ControlViewWalker;
            int visited = 0;
            const int maxVisit = 4000;
            Stopwatch sw = Stopwatch.StartNew();
            var stack = new Stack<AutomationElement>();
            stack.Push(root);
            while (stack.Count > 0 && visited < maxVisit && sw.ElapsedMilliseconds < 1500)
            {
                AutomationElement cur = stack.Pop();
                visited++;
                try
                {
                    int[] rid = cur.GetRuntimeId();
                    if (rid != null && rid.Length == targetId.Length && rid.SequenceEqual(targetId))
                    {
                        return cur;
                    }
                }
                catch { }

                try
                {
                    var children = new List<AutomationElement>();
                    AutomationElement ch = walker.GetFirstChild(cur);
                    while (ch != null)
                    {
                        children.Add(ch);
                        ch = walker.GetNextSibling(ch);
                    }
                    for (int i = children.Count - 1; i >= 0; i--)
                    {
                        stack.Push(children[i]);
                    }
                }
                catch { }
            }
            return null;
        }

        private static string DescribeCachedPatternsAndState(AutomationElement node, bool isPassword, out List<string> patterns, out bool isSelected)
        {
            patterns = new List<string>();
            isSelected = false;
            var states = new List<string>();

            if (SafeCachedProp(node, AutomationElement.IsInvokePatternAvailableProperty, false))
            {
                patterns.Add("Invoke");
            }
            if (SafeCachedProp(node, AutomationElement.IsTogglePatternAvailableProperty, false))
            {
                patterns.Add("Toggle");
                object ts = SafeCachedProp<object>(node, TogglePattern.ToggleStateProperty, null);
                if (ts != null)
                {
                    states.Add("toggle=" + ts.ToString());
                }
            }
            if (SafeCachedProp(node, AutomationElement.IsExpandCollapsePatternAvailableProperty, false))
            {
                patterns.Add("ExpandCollapse");
                object es = SafeCachedProp<object>(node, ExpandCollapsePattern.ExpandCollapseStateProperty, null);
                if (es != null && es is ExpandCollapseState && (ExpandCollapseState)es != ExpandCollapseState.LeafNode)
                {
                    states.Add("expand=" + es.ToString());
                }
            }
            if (SafeCachedProp(node, AutomationElement.IsValuePatternAvailableProperty, false))
            {
                patterns.Add("Value");
                if (isPassword)
                {
                    states.Add("val=\"[REDACTED_PASSWORD]\"");
                }
                else
                {
                    string v = SafeCachedProp<string>(node, ValuePattern.ValueProperty, null);
                    if (!string.IsNullOrEmpty(v))
                    {
                        states.Add("val=\"" + SafeTruncate(v.Replace("\r", " ").Replace("\n", " "), 60) + "\"");
                    }
                }
            }
            if (SafeCachedProp(node, AutomationElement.IsSelectionItemPatternAvailableProperty, false))
            {
                patterns.Add("Select");
                if (SafeCachedProp(node, SelectionItemPattern.IsSelectedProperty, false))
                {
                    isSelected = true;
                    states.Add("selected");
                }
            }
            if (SafeCachedProp(node, AutomationElement.IsScrollPatternAvailableProperty, false))
            {
                patterns.Add("Scroll");
            }
            if (SafeCachedProp(node, AutomationElement.IsRangeValuePatternAvailableProperty, false))
            {
                patterns.Add("RangeValue");
                object rv = SafeCachedProp<object>(node, RangeValuePattern.ValueProperty, null);
                if (rv != null)
                {
                    states.Add("range=" + Convert.ToString(rv, CultureInfo.InvariantCulture));
                }
            }
            return string.Join(", ", states);
        }

        private static string DescribePatternsAndState(AutomationElement node, bool isPassword, out List<string> patterns, out bool isSelected)
        {
            patterns = new List<string>();
            isSelected = false;
            var states = new List<string>();

            object obj;
            if (TryPattern(node, InvokePattern.Pattern, out obj))
            {
                patterns.Add("Invoke");
            }
            if (TryPattern(node, TogglePattern.Pattern, out obj))
            {
                var tp = obj as TogglePattern;
                if (tp != null)
                {
                    patterns.Add("Toggle");
                    try { states.Add("toggle=" + tp.Current.ToggleState); } catch { }
                }
            }
            if (TryPattern(node, ExpandCollapsePattern.Pattern, out obj))
            {
                var ecp = obj as ExpandCollapsePattern;
                if (ecp != null)
                {
                    patterns.Add("ExpandCollapse");
                    try
                    {
                        var st = ecp.Current.ExpandCollapseState;
                        if (st != ExpandCollapseState.LeafNode) states.Add("expand=" + st);
                    }
                    catch { }
                }
            }
            if (TryPattern(node, ValuePattern.Pattern, out obj))
            {
                var vp = obj as ValuePattern;
                if (vp != null)
                {
                    patterns.Add("Value");
                    if (isPassword)
                    {
                        states.Add("val=\"[REDACTED_PASSWORD]\"");
                    }
                    else
                    {
                        try
                        {
                            string v = vp.Current.Value;
                            if (!string.IsNullOrEmpty(v)) states.Add("val=\"" + SafeTruncate(v.Replace("\r", " ").Replace("\n", " "), 60) + "\"");
                        }
                        catch { }
                    }
                }
            }
            if (TryPattern(node, SelectionItemPattern.Pattern, out obj))
            {
                var sip = obj as SelectionItemPattern;
                if (sip != null)
                {
                    patterns.Add("Select");
                    try
                    {
                        if (sip.Current.IsSelected)
                        {
                            isSelected = true;
                            states.Add("selected");
                        }
                    }
                    catch { }
                }
            }
            if (TryPattern(node, ScrollPattern.Pattern, out obj))
            {
                patterns.Add("Scroll");
            }
            if (TryPattern(node, RangeValuePattern.Pattern, out obj))
            {
                var rp = obj as RangeValuePattern;
                if (rp != null)
                {
                    patterns.Add("RangeValue");
                    try { states.Add("range=" + rp.Current.Value.ToString(CultureInfo.InvariantCulture)); } catch { }
                }
            }
            return string.Join(", ", states);
        }

        private static bool TryPattern(AutomationElement node, AutomationPattern pattern, out object obj)
        {
            try
            {
                return node.TryGetCurrentPattern(pattern, out obj);
            }
            catch
            {
                obj = null;
                return false;
            }
        }

        private static bool IsMeaningfulControl(string controlType)
        {
            return controlType == "Button" || controlType == "Edit" || controlType == "CheckBox"
                || controlType == "RadioButton" || controlType == "ComboBox" || controlType == "ListItem"
                || controlType == "MenuItem" || controlType == "TabItem" || controlType == "Slider"
                || controlType == "Hyperlink" || controlType == "TreeItem" || controlType == "Document";
        }

        private static string SafeControlTypeName(ControlType ct)
        {
            if (ct == null) return "Control";
            string progId = ct.ProgrammaticName ?? "ControlType.Control";
            int dot = progId.LastIndexOf('.');
            return dot >= 0 && dot + 1 < progId.Length ? progId.Substring(dot + 1) : progId;
        }

        private static string SafeTruncate(string text, int maxLen)
        {
            if (string.IsNullOrEmpty(text)) return "";
            return text.Length <= maxLen ? text : text.Substring(0, maxLen) + "...";
        }
    }
}
