rule Trojan_Win64_OduStealer_2147985589_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/OduStealer!atmn"
        threat_id = "2147985589"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "OduStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "keylogger: LL hook=%p wnd=%p err=%lu" ascii //weight: 3
        $x_3_2 = "OduKlWnd" ascii //weight: 3
        $x_3_3 = "inject_dll: FAILED both attempts" ascii //weight: 3
        $x_3_4 = "inject_dll: CreateRemoteThread on suspended failed, fallback" ascii //weight: 3
        $x_3_5 = "launch_browser: injecting hook DLL..." ascii //weight: 3
        $x_3_6 = "launch_browser: inject_dll FAILED, killing browser" ascii //weight: 3
        $x_3_7 = "keylogger: LL hook=%p wnd=%p err=%lu" ascii //weight: 3
        $x_1_8 = "%s\\odu_%lu.log" ascii //weight: 1
        $x_1_9 = "hvnc_debug.log" ascii //weight: 1
        $x_1_10 = "USOShared.pdb" ascii //weight: 1
        $x_1_11 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_12 = "SELECT host_key, name, encrypted_value, path, expires_utc, is_secure, is_httponly FROM cookies" ascii //weight: 1
        $x_1_13 = "SELECT host, name, value, path, expiry, isSecure, isHttpOnly FROM moz_cookies" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 6 of ($x_1_*))) or
            ((4 of ($x_3_*) and 3 of ($x_1_*))) or
            ((5 of ($x_3_*))) or
            (all of ($x*))
        )
}

