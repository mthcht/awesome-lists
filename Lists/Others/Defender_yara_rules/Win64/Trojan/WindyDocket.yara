rule Trojan_Win64_WindyDocket_A_2147983615_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WindyDocket.A!dha"
        threat_id = "2147983615"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WindyDocket"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "CommonLib.dll" wide //weight: 1
        $x_1_2 = "BeCtrl.Business.Upload" ascii //weight: 1
        $x_1_3 = "UploadDataOkPayload" ascii //weight: 1
        $x_1_4 = "drop-rate injection ENABLED: {0:P0} of UploadData will be silently dropped" wide //weight: 1
        $x_1_5 = "abort job ref={0} at seq={1}: code={2} reason=\"{3}\"" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

