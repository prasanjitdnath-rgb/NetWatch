package com.pj.netwatch

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/** Minimal DER encoder, enough to build X.509 v3 certificates without extra libraries. */
object Der {
    val NULL = byteArrayOf(5, 0)

    private fun len(n: Int): ByteArray = when {
        n < 128 -> byteArrayOf(n.toByte())
        n < 256 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }

    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val l = len(content.size)
        val o = ByteArray(1 + l.size + content.size)
        o[0] = tag.toByte()
        System.arraycopy(l, 0, o, 1, l.size)
        System.arraycopy(content, 0, o, 1 + l.size, content.size)
        return o
    }

    private fun cat(parts: Array<out ByteArray>): ByteArray {
        val o = ByteArrayOutputStream()
        parts.forEach { o.write(it) }
        return o.toByteArray()
    }

    fun seq(vararg p: ByteArray) = tlv(0x30, cat(p))
    fun set(vararg p: ByteArray) = tlv(0x31, cat(p))
    fun int(v: BigInteger) = tlv(0x02, v.toByteArray())
    fun int(v: Long) = int(BigInteger.valueOf(v))
    fun bool(v: Boolean) = tlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0))
    fun utf8(s: String) = tlv(0x0C, s.toByteArray(Charsets.UTF_8))
    fun octets(b: ByteArray) = tlv(0x04, b)
    fun bits(b: ByteArray, unused: Int) = tlv(0x03, byteArrayOf(unused.toByte()) + b)
    fun ctx(n: Int, content: ByteArray) = tlv(0xA0 or n, content)

    fun utc(ms: Long): ByteArray {
        val f = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
        f.timeZone = TimeZone.getTimeZone("UTC")
        return tlv(0x17, f.format(Date(ms)).toByteArray())
    }

    fun oid(s: String): ByteArray {
        val parts = s.split('.').map { it.toLong() }
        val out = ByteArrayOutputStream()
        out.write((parts[0] * 40 + parts[1]).toInt())
        for (i in 2 until parts.size) {
            var v = parts[i]
            val tmp = ArrayList<Int>()
            tmp.add((v and 0x7F).toInt())
            v = v shr 7
            while (v > 0) {
                tmp.add(((v and 0x7F) or 0x80).toInt())
                v = v shr 7
            }
            tmp.reversed().forEach { out.write(it) }
        }
        return tlv(0x06, out.toByteArray())
    }
}

/** Local certificate authority used for HTTPS inspection on the user's own device. */
object CertAuthority {
    private const val CA_CN = "NetWatch Local CA"
    @Volatile var ready = false
        private set
    private lateinit var caKey: PrivateKey
    lateinit var caCert: X509Certificate
        private set
    private lateinit var leafPair: KeyPair
    private val ctxCache = object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?) = size > 300
    }

    private fun name(cn: String) = Der.seq(Der.set(Der.seq(Der.oid("2.5.4.3"), Der.utf8(cn))))
    private val sigAlg get() = Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.NULL)

    private fun ext(oid: String, critical: Boolean, value: ByteArray) =
        if (critical) Der.seq(Der.oid(oid), Der.bool(true), Der.octets(value))
        else Der.seq(Der.oid(oid), Der.octets(value))

    private fun build(
        subjectCn: String, subjectPub: PublicKey, signKey: PrivateKey,
        ca: Boolean, host: String?, years: Int
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val nb = now - 86_400_000L
        val na = now + years * 365L * 86_400_000L
        val exts = ArrayList<ByteArray>()
        if (ca) {
            exts += ext("2.5.29.19", true, Der.seq(Der.bool(true)))
            exts += ext("2.5.29.15", true, Der.bits(byteArrayOf(0x06), 1))
        } else {
            exts += ext("2.5.29.19", true, Der.seq())
            exts += ext("2.5.29.15", true, Der.bits(byteArrayOf(0xA0.toByte()), 5))
            exts += ext("2.5.29.37", false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.1")))
            exts += ext("2.5.29.17", false, Der.seq(Der.tlv(0x82, host!!.toByteArray())))
        }
        val serial = BigInteger(64, SecureRandom()).add(BigInteger.ONE)
        val tbs = Der.seq(
            Der.ctx(0, Der.int(2)),
            Der.int(serial),
            sigAlg,
            name(CA_CN),
            Der.seq(Der.utc(nb), Der.utc(na)),
            name(subjectCn),
            subjectPub.encoded,
            Der.ctx(3, Der.seq(*exts.toTypedArray()))
        )
        val sig = Signature.getInstance("SHA256withRSA").run {
            initSign(signKey); update(tbs); sign()
        }
        val der = Der.seq(tbs, sigAlg, Der.bits(sig, 0))
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun newKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    @Synchronized
    fun init(dir: File) {
        if (ready) return
        val kf = File(dir, "ca.key")
        val cf = File(dir, "ca.crt")
        if (kf.exists() && cf.exists()) {
            try {
                caKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(kf.readBytes()))
                caCert = CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(cf.readBytes())) as X509Certificate
            } catch (e: Exception) {
                kf.delete(); cf.delete()
            }
        }
        if (!kf.exists() || !cf.exists()) {
            val kp = newKeyPair()
            // Self-signed: issuer and subject share the same name.
            val cert = build(CA_CN, kp.public, kp.private, true, null, 10)
            dir.mkdirs()
            kf.writeBytes(kp.private.encoded)
            cf.writeBytes(cert.encoded)
            caKey = kp.private
            caCert = cert
        }
        leafPair = newKeyPair()
        ready = true
    }

    fun caPem(): String {
        val b64 = java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(caCert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    @Synchronized
    fun sslContextFor(host: String): SSLContext = ctxCache.getOrPut(host) {
        val cert = build(host.take(64), leafPair.public, caKey, false, host, 1)
        val pw = "netwatch".toCharArray()
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        ks.setKeyEntry("k", leafPair.private, pw, arrayOf<Certificate>(cert, caCert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pw)
        SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
    }

    /** True when the user has installed our CA in the Android user credential store. */
    fun isInstalled(): Boolean {
        if (!ready) return false
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val mine = caCert.encoded
            ks.aliases().asSequence().filter { it.startsWith("user:") }
                .any { ks.getCertificate(it)?.encoded?.contentEquals(mine) == true }
        } catch (e: Exception) {
            false
        }
    }
}
