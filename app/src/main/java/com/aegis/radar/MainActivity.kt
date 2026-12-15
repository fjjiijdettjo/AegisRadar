package com.aegis.radar

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var statsText: TextView
    private lateinit var logText: TextView
    private val VPN_REQ = 100

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0D1117"))
            setPadding(40, 60, 40, 40)
        }

        val header = TextView(this).apply {
            text = "🛡️ AEGIS RADAR V2.0"
            textSize = 22f
            setTextColor(Color.parseColor("#58A6FF"))
        }

        statsText = TextView(this).apply {
            text = "الحزم المفحوصة: 0  |  الهجمات المحظورة: 0"
            textSize = 15f
            setTextColor(Color.parseColor("#3FB950"))
            setPadding(0, 20, 0, 20)
        }

        val btnStart = Button(this).apply {
            text = "▶ تشغيل الرادار الاستباقي"
            setBackgroundColor(Color.parseColor("#238636"))
            setTextColor(Color.WHITE)
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) startActivityForResult(intent, VPN_REQ)
                else onActivityResult(VPN_REQ, Activity.RESULT_OK, null)
            }
        }

        val btnStop = Button(this).apply {
            text = "⏹ إيقاف الرادار"
            setBackgroundColor(Color.parseColor("#DA3633"))
            setTextColor(Color.WHITE)
            setOnClickListener {
                val stopIntent = Intent(this@MainActivity, AegisVpnService::class.java).apply { action = "STOP" }
                startService(stopIntent)
                logText.append("\n⏹ تم إيقاف الرادار.")
            }
        }

        logText = TextView(this).apply {
            text = "جاهز لرصد الهجمات الاستباقية...\n"
            textSize = 13f
            setTextColor(Color.parseColor("#C9D1D9"))
            setPadding(0, 30, 0, 0)
        }

        val scroll = ScrollView(this).apply { addView(logText) }

        root.addView(header)
        root.addView(statsText)
        root.addView(btnStart)
        root.addView(btnStop)
        root.addView(scroll)
        setContentView(root)

        AegisVpnService.onEvent = { msg, inspected, blocked ->
            runOnUiThread {
                statsText.text = "الحزم المفحوصة: $inspected  |  الهجمات المحظورة: $blocked"
                logText.append("\n$msg")
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQ && resultCode == Activity.RESULT_OK) {
            startService(Intent(this, AegisVpnService::class.java))
            logText.append("\n✅ الرادار يعمل الآن في الخلفية...")
        }
    }
}
