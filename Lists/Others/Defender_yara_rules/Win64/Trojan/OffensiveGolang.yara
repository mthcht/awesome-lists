rule Trojan_Win64_OffensiveGolang_DA_2147983962_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/OffensiveGolang.DA!MTB"
        threat_id = "2147983962"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "OffensiveGolang"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "dd \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v WinHealthMonitor /t REG_SZ /d \"%s\" /f" ascii //weight: 10
        $x_10_2 = {fe c8 f3 0f 6f e1 f3 0f 6f e9 f3 45 0f 6f ea 66 41 0f 61 e2 66 41 0f 72 d5 10 66 41 0f 69 ea f3 0f 6f f4 66 41 0f 72 d2 18 66 0f 61 e5 66 0f 69 f5 f3 0f 6f eb 66 0f 61 e6 f3 0f 6f f3 66 0f db ec 66 0f 71 d4 08 66 0f db f2 66 0f 71 d2 08 66 0f db e3 66 0f 67 f5 66 0f db d3 66 0f 67 d4 f3 0f 6f}  //weight: 10, accuracy: High
        $x_10_3 = "ence='SilentlyContinue';$WarningPreference='SilentlyContinue';$ErrorActionPreference='Continue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encoding]::UTF8;try { " ascii //weight: 10
        $x_10_4 = {39 68 09 00 1c 70 0f 00 39 68 09 00 9e 6a 09 00 34 70 0f 00 9e 6a 09 00 9d 6d 09 00 4c 70 0f 00 9d 6d 09 00 25 6f 09 00 5c 70 0f 00 25 6f 09 00 a9 aa 09 00 6c 70 0f 00 a9 aa 09 00 e3 ae 09 00 8c 70 0f 00 e3 ae 09 00 9b b9 09 00 a4 70 0f 00 9b b9 09 00 7e bb 09 00 bc 70 0f 00 7e bb 09 00 5b ed 09 00 d4 70 0f 00 5b ed 09 00 55 ee 09 00 fc 70 0f 00 55 ee 09 00 a1 ef 09 00 08 71 0f 00 b0 ef 09 00 e5 ef 09 00 20 71 0f 00 e5 ef 09 00 de f0 09 00 28 71 0f 00 de f0 09 00 9e f1 09 00 34 71 0f 00 9e f1 09 00 7b f2 09 00 44 71 0f 00 7b f2 09 00 a7 f2 09 00 58 71 0f 00 a7 f2 09 00 ef f2 09 00 60 71 0f 00 ef f2 09}  //weight: 10, accuracy: High
        $x_10_5 = "EL^@qwtbf}Idby|`|BwgHVyylkuw@^qrPTVFVkGJMukHXDXJs^_CAASEvXW^" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

