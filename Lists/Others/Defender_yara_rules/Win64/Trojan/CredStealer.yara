rule Trojan_Win64_CredStealer_LR_2147978158_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CredStealer.LR!MTB"
        threat_id = "2147978158"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CredStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "78"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[1] Dropper basladi" ascii //weight: 1
        $x_2_2 = "[2] Anahtar okundu" ascii //weight: 2
        $x_3_3 = "[3] Payload okundu:" ascii //weight: 3
        $x_4_4 = "[4] EXE cozuldu:" ascii //weight: 4
        $x_5_5 = "[5] Yaziliyor:" ascii //weight: 5
        $x_6_6 = "[6] Calistiriliyor..." ascii //weight: 6
        $x_7_7 = "[8] Temizleniyor..." ascii //weight: 7
        $x_8_8 = "[HATA] EXE cozulemedi" ascii //weight: 8
        $x_9_9 = "[HATA] Payload bos" ascii //weight: 9
        $x_10_10 = "[RES-5] Resource lock edildi" ascii //weight: 10
        $x_11_11 = "[RES-6] Resource okundu:" ascii //weight: 11
        $x_12_12 = "[RES-HATA] LockResource basarisiz" ascii //weight: 12
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CredStealer_BA_2147983606_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CredStealer.BA!MTB"
        threat_id = "2147983606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CredStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "encrypted_key" ascii //weight: 1
        $x_1_2 = {25 50 72 6f 67 72 61 6d 44 61 74 61 25 5c 7a 7a [0-31] 70 72 6f 62 65}  //weight: 1, accuracy: Low
        $x_1_3 = "%s\\bk_%s.txt" ascii //weight: 1
        $x_1_4 = "%s\\zzd_ran.txt" ascii //weight: 1
        $x_1_5 = "zzd.dll" ascii //weight: 1
        $x_1_6 = "CryptUnprotectData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CredStealer_BB_2147983607_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CredStealer.BB!MTB"
        threat_id = "2147983607"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CredStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {89 5c 24 10 89 5c 24 0c 89 5c 24 08 89 54 24 24 89 4c 24 1c 89 4c 24 18 c7 44 24 14 00 00 00 08 89 34 24 ff 15}  //weight: 2, accuracy: High
        $x_1_2 = "powershell.exe -NoP -NonI -ExecutionPolicy Bypass -WindowStyle Hidden -File" ascii //weight: 1
        $x_1_3 = "zz9911.ps1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

