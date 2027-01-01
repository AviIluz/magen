//go:build windows

package desktop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"magen-v1-core/internal/installer"
	"magen-v1-core/internal/platform"
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsVisible      = 0x10000000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	wsBorder       = 0x00800000
	wsExLayoutRTL  = 0x00400000
	wsExRTLReading = 0x00002000

	bsAutoRadioButton = 0x00000009
	bsPushButton      = 0x00000000
	bsDefPushButton   = 0x00000001
	bsGroupBox        = 0x00000007
	bmGetCheck        = 0x00F0
	bmSetCheck        = 0x00F1
	bstChecked        = 1
	bstUnchecked      = 0

	esPassword    = 0x0020
	esAutoHScroll = 0x0080

	wmCreate   = 0x0001
	wmDestroy  = 0x0002
	wmCommand  = 0x0111
	wmTimer    = 0x0113
	wmSetFont  = 0x0030
	wmCtlColor = 0x0138 // WM_CTLCOLORSTATIC
	wmClose    = 0x0010

	swShow        = 5
	colorWindow   = 5
	idcArrow      = 32512
	fwRegular     = 400
	fwBold        = 700
	defaultChar   = 1
	transpBkMode  = 1
	bnClicked     = 0
	timerRefresh  = 1
	refreshMillis = 4000

	idStatusLabel = 1001
	idHealthLabel = 1002
	idTestLabel   = 1003
	idPwEdit      = 1010
	idBtnApply    = 1020
	idBtnStop     = 1021
	idBtnTest     = 1022
	idBtnCA       = 1023
	idBtnWeb      = 1024
	idRadioBase   = 1100 // 1101..1105
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct{ x, y int32 }

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	gdi32                = syscall.NewLazyDLL("gdi32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procLoadCursorW      = user32.NewProc("LoadCursorW")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procSetWindowTextW   = user32.NewProc("SetWindowTextW")
	procGetWindowTextW   = user32.NewProc("GetWindowTextW")
	procSetTimer         = user32.NewProc("SetTimer")
	procKillTimer        = user32.NewProc("KillTimer")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procSetBkMode        = gdi32.NewProc("SetBkMode")
	procSetTextColor     = gdi32.NewProc("SetTextColor")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procGetFocus         = user32.NewProc("GetFocus")
)

type winApp struct {
	uiPort       int
	hwnd         uintptr
	hStatus      uintptr
	hHealth      uintptr
	hTest        uintptr
	hPwEdit      uintptr
	hBtnStop     uintptr
	hBtnCA       uintptr
	radios       [6]uintptr // 1..5
	fontNormal   uintptr
	fontBold     uintptr
	fontTitle    uintptr
	brushGreen   uintptr
	brushRed     uintptr
	brushAmber   uintptr
	brushWhite   uintptr
	statusColor  int // 0=amber, 1=green, 2=red
	lastPaused   bool
	userPicked   bool
	pickedLevel  int
	sessionToken string
	client       *http.Client
}

var app *winApp

// Run opens the native NetSpark-style Win32 desktop window connected to http://127.0.0.1:<uiPort>.
func Run(uiPort int) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	app = &winApp{
		uiPort:      uiPort,
		pickedLevel: 5,
		client:      &http.Client{Timeout: 4 * time.Second},
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("MagenDesktopWindow")
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	app.brushGreen, _, _ = procCreateSolidBrush.Call(0x00346516) // RGB(22,101,52)
	app.brushRed, _, _ = procCreateSolidBrush.Call(0x001B1B99)   // RGB(153,27,27)
	app.brushAmber, _, _ = procCreateSolidBrush.Call(0x000C419A) // RGB(154,65,12)
	app.brushWhite, _, _ = procCreateSolidBrush.Call(0x00FFFFFF)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hCursor:       cursor,
		hbrBackground: uintptr(colorWindow + 1),
		lpszClassName: clsName,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	title, _ := syscall.UTF16PtrFromString("מגן — הגנת רשת מקומית")
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	exStyle := uintptr(wsExLayoutRTL | wsExRTLReading)
	hwnd, _, err := procCreateWindowExW.Call(
		exStyle,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(title)),
		style,
		220, 120, 520, 610,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	app.hwnd = hwnd
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func makeFont(height, weight int32) uintptr {
	face, _ := syscall.UTF16PtrFromString("Segoe UI")
	h, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, defaultChar, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return h
}

func createCtrl(hwnd uintptr, className, text string, style uintptr, x, y, w, h, id int, font uintptr) uintptr {
	cls, _ := syscall.UTF16PtrFromString(className)
	txt, _ := syscall.UTF16PtrFromString(text)
	hInst, _, _ := procGetModuleHandleW.Call(0)
	ctrl, _, _ := procCreateWindowExW.Call(
		wsExRTLReading,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(txt)),
		style|wsChild|wsVisible,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		hwnd, uintptr(id), hInst, 0,
	)
	if font != 0 {
		procSendMessageW.Call(ctrl, wmSetFont, font, 1)
	}
	return ctrl
}

func setText(h uintptr, text string) {
	if h == 0 {
		return
	}
	ptr, _ := syscall.UTF16PtrFromString(text)
	procSetWindowTextW.Call(h, uintptr(unsafe.Pointer(ptr)))
}

func getText(h uintptr) string {
	var buf [256]uint16
	procGetWindowTextW.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:])
}

func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		app.fontNormal = makeFont(-14, fwRegular)
		app.fontBold = makeFont(-15, fwBold)
		app.fontTitle = makeFont(-22, fwBold)

		app.hStatus = createCtrl(hwnd, "STATIC", "  🛡️  מגן — בודק מצב הגנה…", 0x0200 /*SS_CENTERIMAGE*/, 18, 16, 466, 58, idStatusLabel, app.fontTitle)
		app.hHealth = createCtrl(hwnd, "STATIC", "מנוע: בודק…\r\nפרוקסי: בודק…\r\nתעודת אבטחה: בודק…", 0, 22, 86, 458, 72, idHealthLabel, app.fontNormal)

		createCtrl(hwnd, "BUTTON", "רמת שמירה", bsGroupBox, 18, 164, 466, 178, 0, app.fontBold)
		labels := []struct {
			id   int
			text string
		}{
			{5, "5. רמת שמירה קיצונית (ברירת מחדל) — אתרים, וידאו, תמונות, רשתות ועקיפות"},
			{4, "4. מחמירה — אלימות, בידור וסרטונים לא מאושרים"},
			{3, "3. מאוזנת — כולל פגיעה עצמית (רשימה חלקית)"},
			{2, "2. מאוזנת קלה — הימורים, סמים, הכרויות וחיפוש בטוח"},
			{1, "1. בסיסית — תכנים פוגעניים ועקיפות בלבד"},
		}
		y := 190
		for _, l := range labels {
			app.radios[l.id] = createCtrl(hwnd, "BUTTON", l.text, bsAutoRadioButton|wsTabStop, 32, y, 440, 26, idRadioBase+l.id, app.fontNormal)
			y += 29
		}
		procSendMessageW.Call(app.radios[5], bmSetCheck, bstChecked, 0)

		createCtrl(hwnd, "BUTTON", "סיסמה (רק להורדת רמה או עצירת הגנה)", bsGroupBox, 18, 352, 466, 86, 0, app.fontBold)
		createCtrl(hwnd, "STATIC", "לבדיקות או להעלאת רמה לא צריך סיסמה.", 0, 32, 376, 438, 20, 0, app.fontNormal)
		app.hPwEdit = createCtrl(hwnd, "EDIT", "", wsBorder|wsTabStop|esPassword|esAutoHScroll, 32, 398, 438, 28, idPwEdit, app.fontNormal)

		createCtrl(hwnd, "BUTTON", "הפעל / שמור רמה", bsDefPushButton|wsTabStop, 18, 450, 228, 38, idBtnApply, app.fontBold)
		app.hBtnStop = createCtrl(hwnd, "BUTTON", "עצור הגנה", bsPushButton|wsTabStop, 256, 450, 228, 38, idBtnStop, app.fontBold)

		createCtrl(hwnd, "BUTTON", "בדיקת הגנה", bsPushButton|wsTabStop, 18, 496, 148, 32, idBtnTest, app.fontNormal)
		app.hBtnCA = createCtrl(hwnd, "BUTTON", "התקן תעודת אבטחה", bsPushButton|wsTabStop, 174, 496, 158, 32, idBtnCA, app.fontNormal)
		createCtrl(hwnd, "BUTTON", "פתח בממשק ווב", bsPushButton|wsTabStop, 340, 496, 144, 32, idBtnWeb, app.fontNormal)

		app.hTest = createCtrl(hwnd, "STATIC", "לחץ 'בדיקת הגנה' לאימות חי של חסימת YouTube ו-DoH דרך הפרוקסי.", 0, 22, 536, 458, 36, idTestLabel, app.fontNormal)

		app.refreshStatus()
		procSetTimer.Call(hwnd, timerRefresh, refreshMillis, 0)
		return 0

	case wmCtlColor:
		if lParam == app.hStatus {
			procSetBkMode.Call(wParam, transpBkMode)
			procSetTextColor.Call(wParam, 0x00FFFFFF)
			switch app.statusColor {
			case 1:
				return app.brushGreen
			case 2:
				return app.brushRed
			default:
				return app.brushAmber
			}
		}

	case wmTimer:
		if wParam == timerRefresh {
			app.refreshStatus()
		}
		return 0

	case wmCommand:
		id := int(wParam & 0xFFFF)
		code := int((wParam >> 16) & 0xFFFF)
		if code == bnClicked {
			if id >= idRadioBase+1 && id <= idRadioBase+5 {
				app.userPicked = true
				app.pickedLevel = id - idRadioBase
				return 0
			}
			switch id {
			case idBtnApply:
				app.onApply()
			case idBtnStop:
				app.onToggleStop()
			case idBtnTest:
				app.onSelfTest()
			case idBtnCA:
				app.onInstallCA()
			case idBtnWeb:
				_ = platform.OpenBrowser(fmt.Sprintf("http://127.0.0.1:%d/", app.uiPort))
			}
		}
		return 0

	case wmClose:
		procKillTimer.Call(hwnd, timerRefresh)
		procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return ret
}

func (a *winApp) baseURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", a.uiPort)
}

func (a *winApp) apiJSON(method, path string, payload any) (int, map[string]any, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.baseURL()+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.sessionToken != "" {
		req.Header.Set("X-Magen-Session", a.sessionToken)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}

func (a *winApp) ensureSessionIfPasswordTyped() error {
	pw := strings.TrimSpace(getText(a.hPwEdit))
	if pw == "" {
		return nil
	}
	code, data, err := a.apiJSON(http.MethodPost, "/api/auth/login", map[string]string{"password": pw})
	if err != nil {
		return err
	}
	if code == http.StatusOK {
		if tok, ok := data["token"].(string); ok {
			a.sessionToken = tok
		}
		return nil
	}
	// If no password set yet, try setup!
	if msg, _ := data["error"].(string); strings.Contains(msg, "לא הוגדרה") {
		sc, sd, se := a.apiJSON(http.MethodPost, "/api/auth/setup", map[string]string{"password": pw})
		if se == nil && sc == http.StatusOK {
			if tok, ok := sd["token"].(string); ok {
				a.sessionToken = tok
			}
			return nil
		}
	}
	if msg, ok := data["error"].(string); ok && msg != "" {
		return fmt.Errorf("%s", msg)
	}
	return fmt.Errorf("סיסמה שגויה")
}

func (a *winApp) refreshStatus() {
	code, data, err := a.apiJSON(http.MethodGet, "/api/status", nil)
	if err != nil || code != http.StatusOK {
		a.statusColor = 2
		setText(a.hStatus, "  ⚠️  מנוע מגן לא פועל")
		setText(a.hHealth, "לא ניתן להתחבר לשירות הרקע.\r\nלחץ 'הפעל / שמור רמה' או הפעל את מגן מחדש.")
		return
	}
	sup, _ := data["supervisor"].(map[string]any)
	cfg, _ := data["config"].(map[string]any)

	mode, _ := sup["mode"].(string)
	ok, _ := sup["ok"].(bool)
	proxyOn, _ := sup["proxy_applied"].(bool)
	caVerified, _ := sup["ca_verified"].(bool)
	httpsOn, _ := sup["https_inspect_on"].(bool)
	lvlFloat, _ := cfg["level"].(float64)
	lvl := int(lvlFloat)

	a.lastPaused = mode == "paused"
	if a.lastPaused {
		a.statusColor = 0
		setText(a.hStatus, "  הגנת רשת מושבתת")
		setText(a.hBtnStop, "הפעל הגנה")
	} else if ok {
		a.statusColor = 1
		setText(a.hStatus, fmt.Sprintf("  🛡️  הגנת רשת פעילה (רמה %d)", lvl))
		setText(a.hBtnStop, "עצור הגנה")
	} else {
		a.statusColor = 2
		setText(a.hStatus, "  ⚠️  נדרשת בדיקה — רכיב כבוי")
		setText(a.hBtnStop, "עצור הגנה")
	}

	engTxt := "לא פעיל"
	if mode == "active" {
		if wh, _ := sup["worker_healthy"].(bool); wh {
			engTxt = "פעיל ותקין"
		}
	} else if mode == "paused" {
		engTxt = "עצור"
	}
	prxTxt := "כבוי (דפדפנים לא מסוננים!)"
	if proxyOn {
		prxTxt = "פעיל ומאומת"
	}
	caTxt := "טרם אושרה (חסימת אתרים פעילה בלעדיה)"
	if caVerified {
		caTxt = "מותקנת ומאומתת"
		if httpsOn {
			caTxt += " · סינון HTTPS פעיל"
		}
	}
	lastErr, _ := sup["last_log_error"].(string)
	errLine := "שגיאה אחרונה: ללא שגיאות"
	if lastErr != "" {
		errLine = "שגיאה אחרונה בלוג: " + lastErr
	}
	setText(a.hHealth, fmt.Sprintf("מנוע סינון: %s\r\nפרוקסי מערכת: %s\r\nתעודת אבטחה: %s\r\n%s", engTxt, prxTxt, caTxt, errLine))

	// NEVER touch hPwEdit focus or text during refresh!
	focused, _, _ := procGetFocus.Call()
	isRadioFocused := false
	for i := 1; i <= 5; i++ {
		if focused == a.radios[i] {
			isRadioFocused = true
			break
		}
	}
	if !a.userPicked && !isRadioFocused && lvl >= 1 && lvl <= 5 {
		a.pickedLevel = lvl
		for i := 1; i <= 5; i++ {
			st := uintptr(bstUnchecked)
			if i == lvl {
				st = bstChecked
			}
			procSendMessageW.Call(a.radios[i], bmSetCheck, st, 0)
		}
	}
}

func (a *winApp) onApply() {
	if err := a.ensureSessionIfPasswordTyped(); err != nil {
		setText(a.hTest, "שגיאת סיסמה: "+err.Error())
		return
	}
	code, data, err := a.apiJSON(http.MethodPost, "/api/apply", map[string]any{
		"level":               a.pickedLevel,
		"safe_search_enabled": true,
		"block_images_in_max": true,
	})
	if err != nil {
		setText(a.hTest, "שגיאה בחיבור למנוע: "+err.Error())
		return
	}
	if code != http.StatusOK {
		msg, _ := data["error"].(string)
		setText(a.hTest, "לא הופעל: "+msg)
		return
	}
	a.userPicked = false
	setText(a.hTest, fmt.Sprintf("✅ רמה %d נשמרה והופעלה מיד במנוע.", a.pickedLevel))
	a.refreshStatus()
}

func (a *winApp) onToggleStop() {
	if a.lastPaused {
		a.onApply()
		return
	}
	if err := a.ensureSessionIfPasswordTyped(); err != nil {
		setText(a.hTest, "נדרשת סיסמה לעצירת ההגנה: "+err.Error())
		return
	}
	code, data, err := a.apiJSON(http.MethodPost, "/api/protection", map[string]string{"action": "pause"})
	if err != nil || code != http.StatusOK {
		msg, _ := data["error"].(string)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		setText(a.hTest, "לא ניתן לעצור: "+msg)
		return
	}
	setText(a.hTest, "⏸️ הגנת הרשת נעצרה.")
	a.refreshStatus()
}

func (a *winApp) onSelfTest() {
	setText(a.hTest, "בודק חי דרך הפרוקסי (YouTube, DoH, אתר מותר)…")
	go func() {
		code, data, err := a.apiJSON(http.MethodPost, "/api/selftest", nil)
		if err != nil || code != http.StatusOK {
			setText(a.hTest, "הבדיקה נכשלה: "+fmt.Sprintf("%v", err))
			return
		}
		allOK, _ := data["all_critical_ok"].(bool)
		items, _ := data["items"].([]any)
		var passed, failed int
		for _, it := range items {
			m, _ := it.(map[string]any)
			st, _ := m["status"].(string)
			if st == "pass" {
				passed++
			} else if st == "fail" {
				failed++
			}
		}
		if allOK {
			setText(a.hTest, fmt.Sprintf("✅ בדיקה עברה! (%d עברו, 0 נכשלו — YouTube ו-DoH חסומים בפועל)", passed))
		} else {
			setText(a.hTest, fmt.Sprintf("❌ נמצאה תקלה! (%d נכשלו — פתח ממשק ווב לפירוט מלא)", failed))
		}
		a.refreshStatus()
	}()
}

func (a *winApp) onInstallCA() {
	if !installer.AskYesNo("התקנת תעודת אבטחה", "התעודה תאפשר לסנן תמונות וסרטונים בתוך אתרים מוצפנים. היא תתווסף לחנות האמון של משתמש Windows זה. להמשיך?") {
		setText(a.hTest, "התקנת תעודת האבטחה בוטלה.")
		return
	}
	setText(a.hTest, "מתקין ומוודא את תעודת האבטחה…")
	go func() {
		code, data, err := a.apiJSON(http.MethodPost, "/api/ca/install", nil)
		if err != nil || code != http.StatusOK {
			msg, _ := data["error"].(string)
			if msg == "" && err != nil {
				msg = err.Error()
			}
			setText(a.hTest, "התעודה לא אושרה: "+msg)
			return
		}
		setText(a.hTest, "✅ תעודת האבטחה אושרה ואומתה לפי טביעת אצבע!")
		a.refreshStatus()
	}()
}
