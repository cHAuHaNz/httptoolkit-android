package simplifiedbytes.sluice

import android.os.Build

fun formatTag(tag: String): String {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        if (tag.startsWith("simplifiedbytes.sluice")) {
            tag
        } else {
            // In some cases (e.g. coroutines) our code runs in the context of
            // other classes - make sure we prefix it for findability regardless.
            "simplifiedbytes.sluice ($tag)"
        }
    } else {
        // Before API 24 there's a 23 char length limit we need to stay under:
        (
            if (tag.startsWith("simplifiedbytes.sluice")) {
                tag.replace("simplifiedbytes.sluice", "simplifiedbytes...")
            } else {
                // In some cases (e.g. coroutines) our code runs in the context of
                // other classes - make sure we prefix it for findability regardless.
                "simplifiedbytes... ($tag)"
            }
        ).substring(0, 23)
    }
}

val Any.TAG: String
    get() {
        return formatTag(javaClass.name)
    }
