rule Trojan_Win64_Xegumumune_SX_2147965831_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.SX!MTB"
        threat_id = "2147965831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Kong\\Keylogger" ascii //weight: 30
        $x_10_2 = "Software\\Kong\\Client\\ClientVersion" ascii //weight: 10
        $x_5_3 = "[Local\\ClientMutex_%08X" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_MK_2147966745_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.MK!MTB"
        threat_id = "2147966745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b cf 40 0f b6 c7 83 e1 07 49 8b d0 c1 e1 03 ff c7 48 d3 ea 69 c8 9d 00 00 00 32 d1 88 16 48 ff c6 83 ff 10}  //weight: 20, accuracy: High
        $x_15_2 = {8b c2 03 d3 83 e0 0f 42 8a 84 ?? ?? ?? ?? ?? 30 01 48 03 cb 41 3b d6}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_MK_2147966745_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.MK!MTB"
        threat_id = "2147966745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 c8 4c 8b c6 41 c1 e1 10 8b d5 49 83 c9 01 48 8b cf 49 8b c1 48 0d 00 00 00 c0 81 fd 01 01 00 00 4c 0f 44 c8 ff 15}  //weight: 20, accuracy: High
        $x_10_2 = "--no-sandbox --disable-gpu --user-data-dir=\"%s\\ch_h" ascii //weight: 10
        $x_5_3 = "[SYSTEM] Keylog Channel Active" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_A_2147977156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.A!MTB"
        threat_id = "2147977156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[CLIPJACK]%d|%d" wide //weight: 15
        $x_10_2 = "clipjack" wide //weight: 10
        $x_5_3 = "StealthMsgCls" wide //weight: 5
        $x_3_4 = "deserialize_kernel_params failed" wide //weight: 3
        $x_2_5 = "Kernel is busy..." wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_B_2147977816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.B!MTB"
        threat_id = "2147977816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 84 11 ?? ?? ?? ?? 32 c1 48 ff c1 34 5a 88 44 0c 57 48 83 f9}  //weight: 20, accuracy: Low
        $x_15_2 = {41 b9 19 00 02 00 45 33 c0 48 8b d5 48 c7 c1 01 00 00 80 48 89 5c 24 30 48 89 44 24 20 41 ff d6}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_MX_2147978909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.MX!MTB"
        threat_id = "2147978909"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "SecurityLab" ascii //weight: 2
        $x_1_2 = "Task Scheduler + Run + RunOnce registry keys" ascii //weight: 1
        $x_1_3 = "Startup persistence registered" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Xegumumune_NM_2147983651_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Xegumumune.NM!MTB"
        threat_id = "2147983651"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Xegumumune"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "exec(compile(_z.decompress(_b.b85decode(_BLOB)).decode('utf-8')" ascii //weight: 2
        $x_2_2 = "startKeylog" ascii //weight: 2
        $x_2_3 = "clipRead" ascii //weight: 2
        $x_1_4 = "enablePriv" ascii //weight: 1
        $x_1_5 = "stopSvcQuiet" ascii //weight: 1
        $x_1_6 = "postJSONKey" ascii //weight: 1
        $x_1_7 = "python" ascii //weight: 1
        $x_1_8 = "powershell-NoProfile--watchdog" ascii //weight: 1
        $x_2_9 = "Add-MpPreference -ExclusionPath" ascii //weight: 2
        $x_1_10 = "SilentlyContinue" ascii //weight: 1
        $x_2_11 = "CommandschtasksdefenderPrograms" ascii //weight: 2
        $x_1_12 = "LOCALAPPDATA\\Environment" ascii //weight: 1
        $x_1_13 = "System32tasklisttaskkillRDp" ascii //weight: 1
        $x_2_14 = "schtasksdefenderPrograms" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

