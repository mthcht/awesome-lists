rule Trojan_Win32_NIKRAT_2147982849_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Query" wide //weight: 10
        $x_10_3 = "/TN NIKGuardian" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NIKRAT_2147982849_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "cscript" wide //weight: 10
        $x_10_2 = "//Nologo" wide //weight: 10
        $x_10_3 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 6e 00 69 00 6b 00 5f 00 31 00 37 00 39 00 33 00 33 00 37 00 37 00 32 00 [0-9] 30 00 30 00 2e 00 76 00 62 00 73 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NIKRAT_2147982849_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/RL HIGHEST" wide //weight: 10
        $x_10_4 = "/sc minute" wide //weight: 10
        $x_10_5 = "/mo 1" wide //weight: 10
        $x_10_6 = {2f 00 74 00 6e 00 20 00 [0-1] 4e 00 6f 00 74 00 69 00 66 00 79 00}  //weight: 10, accuracy: Low
        $x_10_7 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 50 00 72 00 6f 00 74 00 65 00 63 00 74 00 5c 00 [0-39] 5c 00 4e 00 6f 00 74 00 69 00 66 00 79 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NIKRAT_2147982849_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.handleWifiSteal" ascii //weight: 3
        $x_2_2 = "main.handlePasswords" ascii //weight: 2
        $x_3_3 = "main.handleCommand.func1" ascii //weight: 3
        $x_2_4 = "main.sendResult.func1" ascii //weight: 2
        $x_2_5 = "main.screenStreamLoop.func1" ascii //weight: 2
        $x_1_6 = "main.encryptPayload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NIKRAT_2147982849_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.handleTokenGrab" ascii //weight: 3
        $x_3_2 = "main.handleCryptoSteal" ascii //weight: 3
        $x_3_3 = "main.handleBrowserWalletExport" ascii //weight: 3
        $x_3_4 = "main.handleCOMHijack" ascii //weight: 3
        $x_2_5 = "main.handleStealthMode" ascii //weight: 2
        $x_2_6 = "main.handleHVNCStart" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NIKRAT_2147982849_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NIKRAT!atmn"
        threat_id = "2147982849"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NIKRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.handleWifiSteal" ascii //weight: 3
        $x_3_2 = "main.handlePasswords" ascii //weight: 3
        $x_2_3 = "main.wifiGrab" ascii //weight: 2
        $x_1_4 = "key4.db" ascii //weight: 1
        $x_3_5 = "main.handleCMD" ascii //weight: 3
        $x_2_6 = "main.quietCmd" ascii //weight: 2
        $x_2_7 = "main.wsConnect" ascii //weight: 2
        $x_2_8 = "main.pinnedTLSConfig" ascii //weight: 2
        $x_2_9 = "main.encryptPayload" ascii //weight: 2
        $x_2_10 = "main.decryptPayload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

