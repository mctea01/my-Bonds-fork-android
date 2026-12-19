package diw.wallet.core.credential

import diw.wallet.core.oid4vci.CredentialConfiguration
import diw.wallet.core.oid4vci.DisplayInfo
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Claim names in the user's language. Order: names the credential's issuer gave, names this wallet gave its own
 * credentials (keyed by the bare claim path, no locale), names learned from other issuers' metadata, built-in names for common claims, an issuer name without a language, the credential type's
 * own name, then the claim name made readable. Issuer and learned names are keyed "locale|claim" for every
 * language the issuer gave, so a later change of the device language still finds them; [learned] is persisted
 * by the caller.
 */
class ClaimLabels(locales: List<String>, val learned: MutableMap<String, String> = mutableMapOf()) {
    private val tag = (locales.firstOrNull() ?: "en").lowercase()
    private val language = tag.substringBefore('-')

    fun label(path: List<String>, issuerNames: Map<String, String>, typeName: String? = null): String {
        val key = path.joinToString(".")
        val name = path.lastOrNull() ?: return key
        find(issuerNames, key)?.let { return it }
        issuerNames[key]?.let { return it }
        find(learned, key)?.let { return it }
        find(learned, name)?.let { return it }
        BUILT_IN[language]?.get(name)?.let { return withParent(path, it) }
        issuerNames["|$key"]?.let { return it }
        if (typeName != null && typeName != name) return typeName
        return humanize(name)
    }

    /** Remembers the names every configuration of an issuer gives, in all its languages. */
    fun learn(configurations: Collection<CredentialConfiguration>): Boolean {
        var changed = false
        for (c in configurations) {
            for ((k, name) in issuerNames(c)) {
                val locale = k.substringBefore('|')
                if (locale.isEmpty()) continue
                val path = k.substringAfter('|')
                if (learned.put(k, name) != name) changed = true
                if (learned.put("$locale|${path.substringAfterLast('.')}", name) != name) changed = true
            }
        }
        return changed
    }

    /** The user's locale first, then the same language in another region (zh-TW, then zh-HK or zh). */
    private fun find(names: Map<String, String>, key: String): String? =
        names["$tag|$key"] ?: names.entries.firstOrNull { (k, _) ->
            k.substringAfter('|') == key && k.substringBefore('|').substringBefore('-') == language
        }?.value

    private fun withParent(path: List<String>, name: String): String {
        if (path.size < 2) return name
        val parent = BUILT_IN[language]?.get(path[path.size - 2]) ?: return name
        return "$parent / $name"
    }

    companion object {
        /**
         * Claim names from a configuration's metadata (1.0 claims array, or the draft 13 object form) keyed
         * "locale|claim path" with the locale lowercased; a name without a locale is keyed "|claim path".
         */
        fun issuerNames(config: CredentialConfiguration): Map<String, String> {
            val out = mutableMapOf<String, String>()
            val claims = config.claims
            if (claims != null) {
                for (c in claims.filterIsInstance<JsonObject>()) {
                    val path = (c["path"] as? JsonArray)?.map { (it as? JsonPrimitive)?.content ?: "" } ?: continue
                    names(c["display"], path.joinToString("."), out)
                }
            } else {
                // Draft 13: {"claim": {"display": [...]}} or for mdoc {"namespace": {"element": {...}}}.
                (config.raw["claims"] as? JsonObject)?.let { walk(it, emptyList(), out) }
                ((config.raw["credential_definition"] as? JsonObject)?.get("credentialSubject") as? JsonObject)?.let { walk(it, emptyList(), out) }
            }
            return out
        }

        private fun walk(o: JsonObject, prefix: List<String>, out: MutableMap<String, String>) {
            for ((k, v) in o) {
                if (v !is JsonObject) continue
                val path = prefix + k
                v["display"]?.let { names(it, path.joinToString("."), out) }
                walk(v, path, out)
            }
        }

        private fun names(display: JsonElement?, key: String, out: MutableMap<String, String>) {
            for (d in DisplayInfo.list(display as? JsonArray)) {
                val name = d.name ?: continue
                out.putIfAbsent("${d.locale?.lowercase() ?: ""}|$key", name)
            }
        }

        /** given_name -> Given name, cardNumber -> Card number. */
        fun humanize(name: String): String {
            val words = name.replace(Regex("([a-z0-9])([A-Z])"), "$1 $2").replace('_', ' ').replace('-', ' ').trim()
            return words.lowercase().replaceFirstChar { it.uppercase() }
        }

        /** Common claims of OpenID Connect, SD-JWT VC PID, ISO 18013-5 mDL and W3C credentials. */
        val BUILT_IN: Map<String, Map<String, String>> = mapOf(
            "zh" to mapOf(
                "name" to "姓名", "given_name" to "名字", "family_name" to "姓氏", "middle_name" to "中間名",
                "nickname" to "暱稱", "birthdate" to "出生日期", "birth_date" to "出生日期", "gender" to "性別", "sex" to "性別",
                "email" to "電子郵件", "email_address" to "電子郵件", "phone_number" to "電話號碼", "mobile_phone_number" to "手機號碼",
                "address" to "地址", "formatted" to "完整地址", "street_address" to "街道地址", "locality" to "城市", "region" to "地區",
                "postal_code" to "郵遞區號", "country" to "國家", "house_number" to "門牌號碼", "street" to "街道", "city" to "城市",
                "nationality" to "國籍", "nationalities" to "國籍", "picture" to "照片", "portrait" to "照片",
                "birth_family_name" to "出生時姓氏", "birth_given_name" to "出生時名字", "family_name_birth" to "出生時姓氏",
                "given_name_birth" to "出生時名字", "place_of_birth" to "出生地", "birth_place" to "出生地",
                "age_over_12" to "年滿 12 歲", "age_over_14" to "年滿 14 歲", "age_over_16" to "年滿 16 歲",
                "age_over_18" to "年滿 18 歲", "age_over_21" to "年滿 21 歲", "age_over_65" to "年滿 65 歲",
                "age_equal_or_over" to "年齡門檻", "age_in_years" to "年齡", "age_birth_year" to "出生年份",
                "resident_address" to "居住地址", "resident_country" to "居住國家", "resident_state" to "居住州省",
                "resident_city" to "居住城市", "resident_postal_code" to "居住地郵遞區號", "resident_street" to "居住街道",
                "resident_house_number" to "居住門牌號碼", "issuing_authority" to "發證機關", "issuing_country" to "發證國家",
                "issuing_jurisdiction" to "發證轄區", "issuance_date" to "核發日期", "issue_date" to "核發日期",
                "date_of_issuance" to "核發日期", "expiry_date" to "到期日", "date_of_expiry" to "到期日",
                "document_number" to "證件號碼", "personal_administrative_number" to "個人行政編號",
                "administrative_number" to "行政編號", "driving_privileges" to "駕駛類別", "vehicle_category_code" to "車輛類別",
                "un_distinguishing_sign" to "國際識別代碼", "height" to "身高", "weight" to "體重", "eye_colour" to "眼睛顏色",
                "hair_colour" to "頭髮顏色", "portrait_capture_date" to "照片拍攝日期", "signature_usual_mark" to "簽名",
                "id" to "識別碼", "cardNumber" to "卡號", "idNumber" to "身分證字號", "birthDate" to "出生日期",
                "givenName" to "名字", "familyName" to "姓氏", "phone" to "電話", "title" to "職稱", "organization" to "組織",
                "unifiedNo" to "身分證統一編號", "addressOfHousehold" to "戶籍地址", "over18AtIssuance" to "簽發時年滿 18 歲",
            ),
            "ja" to mapOf(
                "name" to "氏名", "given_name" to "名", "family_name" to "姓", "middle_name" to "ミドルネーム",
                "nickname" to "ニックネーム", "birthdate" to "生年月日", "birth_date" to "生年月日", "gender" to "性別", "sex" to "性別",
                "email" to "メールアドレス", "email_address" to "メールアドレス", "phone_number" to "電話番号", "mobile_phone_number" to "携帯電話番号",
                "address" to "住所", "formatted" to "住所（全体）", "street_address" to "番地", "locality" to "市区町村", "region" to "地域",
                "postal_code" to "郵便番号", "country" to "国", "house_number" to "番地", "street" to "通り", "city" to "市区町村",
                "nationality" to "国籍", "nationalities" to "国籍", "picture" to "写真", "portrait" to "写真",
                "birth_family_name" to "出生時の姓", "birth_given_name" to "出生時の名", "family_name_birth" to "出生時の姓",
                "given_name_birth" to "出生時の名", "place_of_birth" to "出生地", "birth_place" to "出生地",
                "age_over_12" to "12 歳以上", "age_over_14" to "14 歳以上", "age_over_16" to "16 歳以上",
                "age_over_18" to "18 歳以上", "age_over_21" to "21 歳以上", "age_over_65" to "65 歳以上",
                "age_equal_or_over" to "年齢の基準", "age_in_years" to "年齢", "age_birth_year" to "生まれ年",
                "resident_address" to "居住地の住所", "resident_country" to "居住国", "resident_state" to "居住地の州・県",
                "resident_city" to "居住地の市区町村", "resident_postal_code" to "居住地の郵便番号", "resident_street" to "居住地の通り",
                "resident_house_number" to "居住地の番地", "issuing_authority" to "発行機関", "issuing_country" to "発行国",
                "issuing_jurisdiction" to "発行管轄区域", "issuance_date" to "発行日", "issue_date" to "発行日",
                "date_of_issuance" to "発行日", "expiry_date" to "有効期限", "date_of_expiry" to "有効期限",
                "document_number" to "証明書番号", "personal_administrative_number" to "個人行政番号",
                "administrative_number" to "行政番号", "driving_privileges" to "運転免許の種類", "vehicle_category_code" to "車両区分",
                "un_distinguishing_sign" to "国際識別記号", "height" to "身長", "weight" to "体重", "eye_colour" to "目の色",
                "hair_colour" to "髪の色", "portrait_capture_date" to "写真の撮影日", "signature_usual_mark" to "署名",
                "id" to "識別子", "cardNumber" to "カード番号", "idNumber" to "身分証番号", "birthDate" to "生年月日",
                "givenName" to "名", "familyName" to "姓", "phone" to "電話番号", "title" to "役職", "organization" to "組織",
                "unifiedNo" to "身分証統一番号", "addressOfHousehold" to "戸籍上の住所", "over18AtIssuance" to "発行時に 18 歳以上",
            ),
            "ko" to mapOf(
                "name" to "이름", "given_name" to "이름", "family_name" to "성", "middle_name" to "중간 이름",
                "nickname" to "별명", "birthdate" to "생년월일", "birth_date" to "생년월일", "gender" to "성별", "sex" to "성별",
                "email" to "이메일", "email_address" to "이메일", "phone_number" to "전화번호", "mobile_phone_number" to "휴대전화 번호",
                "address" to "주소", "formatted" to "전체 주소", "street_address" to "도로명 주소", "locality" to "도시", "region" to "지역",
                "postal_code" to "우편번호", "country" to "국가", "house_number" to "건물 번호", "street" to "도로", "city" to "도시",
                "nationality" to "국적", "nationalities" to "국적", "picture" to "사진", "portrait" to "사진",
                "birth_family_name" to "출생 시 성", "birth_given_name" to "출생 시 이름", "family_name_birth" to "출생 시 성",
                "given_name_birth" to "출생 시 이름", "place_of_birth" to "출생지", "birth_place" to "출생지",
                "age_over_12" to "만 12세 이상", "age_over_14" to "만 14세 이상", "age_over_16" to "만 16세 이상",
                "age_over_18" to "만 18세 이상", "age_over_21" to "만 21세 이상", "age_over_65" to "만 65세 이상",
                "age_equal_or_over" to "연령 기준", "age_in_years" to "나이", "age_birth_year" to "출생 연도",
                "resident_address" to "거주지 주소", "resident_country" to "거주 국가", "resident_state" to "거주 주/도",
                "resident_city" to "거주 도시", "resident_postal_code" to "거주지 우편번호", "resident_street" to "거주지 도로",
                "resident_house_number" to "거주지 건물 번호", "issuing_authority" to "발급 기관", "issuing_country" to "발급 국가",
                "issuing_jurisdiction" to "발급 관할 구역", "issuance_date" to "발급일", "issue_date" to "발급일",
                "date_of_issuance" to "발급일", "expiry_date" to "만료일", "date_of_expiry" to "만료일",
                "document_number" to "문서 번호", "personal_administrative_number" to "개인 행정 번호",
                "administrative_number" to "행정 번호", "driving_privileges" to "운전 면허 종류", "vehicle_category_code" to "차량 종류",
                "un_distinguishing_sign" to "국제 식별 기호", "height" to "키", "weight" to "몸무게", "eye_colour" to "눈 색",
                "hair_colour" to "머리 색", "portrait_capture_date" to "사진 촬영일", "signature_usual_mark" to "서명",
                "id" to "식별자", "cardNumber" to "카드 번호", "idNumber" to "신분증 번호", "birthDate" to "생년월일",
                "givenName" to "이름", "familyName" to "성", "phone" to "전화번호", "title" to "직함", "organization" to "조직",
                "unifiedNo" to "신분증 통일 번호", "addressOfHousehold" to "호적 주소", "over18AtIssuance" to "발급 시 만 18세 이상",
            ),
        )
    }
}
