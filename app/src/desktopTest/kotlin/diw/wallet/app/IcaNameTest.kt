package diw.wallet.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The holder's name an identity claims aggregation lists for a held credential. */
class IcaNameTest {
    private fun c(path: String, value: String, label: String? = null) = Triple(path.split('.'), label, value)

    @Test
    fun wholeNameClaimComesFirst() {
        assertEquals("王小明", FilesModel.holderName(listOf(c("given_name", "小明"), c("family_name", "王"), c("name", " 王小明 "))))
        assertEquals("陳大文", FilesModel.holderName(listOf(c("credentialSubject.xm", "陳大文", "姓名"))))
    }

    @Test
    fun familyAndGivenNamesAreJoinedByScript() {
        // An mdoc path is the namespace and the element.
        val ns = "org.iso.18013.5.1"
        assertEquals("王小明", FilesModel.holderName(listOf(Triple(listOf(ns, "given_name"), null, "小明"), Triple(listOf(ns, "family_name"), null, "王"))))
        assertEquals("Alice Smith", FilesModel.holderName(listOf(c("family_name", "Smith"), c("given_name", "Alice"))))
        assertEquals("Smith", FilesModel.holderName(listOf(c("family_name", "Smith"))))
    }

    @Test
    fun onlyClaimsAboutTheHolderCount() {
        // A W3C credential's own title (vc.name) and names nested in other objects are not the holder's name.
        assertEquals("林美華", FilesModel.holderName(listOf(c("vc.name", "國民身分證"), c("vc.credentialSubject.name", "林美華"))))
        assertEquals("林美華", FilesModel.holderName(listOf(c("credentialSubject.name", "林美華"))))
        assertNull(FilesModel.holderName(listOf(c("vc.name", "國民身分證"), c("parent.name", "林大同"), c("vc.credentialSubject.address.name", "某大樓"))))
    }

    @Test
    fun noNameClaimGivesNull() {
        assertNull(FilesModel.holderName(listOf(c("birth_date", "1990-01-01"), c("name", " "))))
    }
}
