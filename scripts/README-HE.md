# מגן (Windows) — הפעלה ובדיקה מיידית

הגנת רשת מקומית ומכבדת לווינדוס (ללא ענן, ללא חשבון, ללא טלמטריה וללא סריקת ONNX כבדה כברירת מחדל).

## מה תוקן בגרסה זו
1. **חיבור מלא למנוע הרקע + Health אמיתי:** כפתור **"שמור והפעל"** שומר את הרמה הנבחרת, מאמת שהמנוע טען אותה מיד ומפעיל את פרוקסי המערכת. לוח הבריאות מציג בזמן אמת: שירות רקע (פעיל/כבוי), פרוקסי מערכת (פעיל/כבוי), תעודת CA מקומית (מותקנת/חסרה), ושורת שגיאה אחרונה מהלוג. אם רכיב קריטי חסר — מוצגת התראה ברורה במסך.
2. **מצב "רמת שמירה קיצונית" כברירת מחדל (רמה 5):** חסימת תכנים פוגעניים ופסולים, רשתות ושרתי וידאו לא מאושרים (`video`), רשתות חברתיות, משחקים, חדשות, מיסיון ועקיפות DoH/VPN/פרוקסי. SafeSearch נאכף ב-HTTP בכל מנועי החיפוש המרכזיים (Google, Bing, DuckDuckGo, Yahoo, Yandex).
3. **ממשק נקי ומוקפד במסך אחד:** מצב הגנה ברור, בחירת רמה, כפתור "שמור והפעל", שער סיסמה מכבד (Argon2id), ותפריט "הגדרות מתקדמות, בדיקת עקיפות ולוגים" מוסתר/מכווץ.

## הפעלה מיידית (PowerShell בתיקיית החבילה)
```powershell
.\magen.exe start
```
פקודות בדיקה:
```powershell
.\magen.exe health
.\magen.exe test video-test.magen.invalid
.\magen.exe test dns.google
.\magen.exe test blocked-test.magen.invalid
.\magen.exe test example.com
.\magen.exe logs --lines 40
```

## חסימת עקיפות בכל דפדפן ו-SafeSearch ב-HTTPS
```powershell
# ביטול DoH עוקף ונעילת פרוקסי מערכת ב-Chrome / Edge / Brave (הפיך עם -Undo)
powershell -ExecutionPolicy Bypass -File .\harden-browsers.ps1

# אכיפת SafeSearch ב-HTTPS בכל דפדפן ללא תעודת CA מקומית (דורש הרצה כמנהל, הפיך עם -Undo)
powershell -ExecutionPolicy Bypass -File .\enable-safesearch-hosts.ps1
```
**Firefox:** הגדרות ← פרטיות ואבטחה ← DNS over HTTPS ← Off, ובהגדרות רשת ← Use system proxy settings.

## התקנה והסרה נקיות
```powershell
# התקנה (כולל הפעלה אוטומטית בכניסה לווינדוס, בלי UAC)
powershell -ExecutionPolicy Bypass -File .\install.ps1

# הסרה נקייה (משחזר פרוקסי, מסיר autostart ומדיניות דפדפן)
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

## נתיבים קבועים
- קובץ לוג קבוע: `%LOCALAPPDATA%\Magen\logs\magen.log`
- הגדרות (סיסמת Argon2id בלבד): `%LOCALAPPDATA%\Magen\config.json`
- רשימות חיצוניות (אופציונלי, `<category>.txt`): `%LOCALAPPDATA%\Magen\lists\`
- ממשק מקומי: `http://127.0.0.1:17891/`

## מגבלות ידועות (כנות מלאה)
- סריקת תמונות AI כבדה (ONNX/NudeNet) אינה מופעלת כברירת מחדל.
- גישה ישירה לכתובת IP ותעבורה מוצפנת בתוך אפליקציות עצמאיות שאינן מכבדות פרוקסי מערכת — אינן מכוסות ברמת הפרוקסי.
- ללא `enable-safesearch-hosts.ps1` או תעודת CA מקומית, חסימת דומיינים ווידאו פועלת גם ב-HTTPS (דרך `CONNECT`), אך הזרקת SafeSearch אוטומטית חלה על HTTP בלבד.
- רשימת `self_harm` היא רשימת זרע חלקית בלבד.
