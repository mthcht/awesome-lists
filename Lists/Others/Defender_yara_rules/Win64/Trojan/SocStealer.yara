rule Trojan_Win64_SocStealer_KK_2147981005_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SocStealer.KK!MTB"
        threat_id = "2147981005"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SocStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "SELECT origin_url,username_value,password_value FROM logins" ascii //weight: 5
        $x_4_2 = "SELECT host_key,name,encrypted_value FROM cookies" ascii //weight: 4
        $x_3_3 = "SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted" ascii //weight: 3
        $x_2_4 = "\\Exodus\\exodus.wallet\\seed.seco" wide //weight: 2
        $x_1_5 = "lunar_payload.zip" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SocStealer_LR_2147984821_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SocStealer.LR!MTB"
        threat_id = "2147984821"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SocStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "retry inject_all" ascii //weight: 1
        $x_2_2 = "sync: post-start CDP cookies injected" ascii //weight: 2
        $x_3_3 = "autofill_credit_cards" ascii //weight: 3
        $x_4_4 = "masked_credit_cards" ascii //weight: 4
        $x_5_5 = "abe host: DecryptData hr=%08X err=%lu" ascii //weight: 5
        $x_6_6 = "abe sess: Edge parent COM rejected" ascii //weight: 6
        $x_7_7 = "\\AbeOffice\\hvcn_launch.log" ascii //weight: 7
        $x_8_8 = "\\ph_out.dat" ascii //weight: 8
        $x_9_9 = "\\shim_loaded.flag" ascii //weight: 9
        $x_10_10 = "\\AbeOffice\\abe_job\\hint.txt" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

