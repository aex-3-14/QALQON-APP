package uz.qalqon.app.core

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

object History {
    private const val NAME = "qalqon_history"
    @Synchronized fun append(c: Context, title: String, verdict: String, detail: String) {
        val preferences = c.getSharedPreferences(NAME, Context.MODE_PRIVATE)
        val previous = runCatching { JSONArray(preferences.getString("events", "[]")) }.getOrDefault(JSONArray())
        val events = JSONArray()
        events.put(JSONObject().put("time", System.currentTimeMillis()).put("title", title.take(90))
            .put("verdict", verdict.take(24)).put("detail", detail.take(200)))
        for (i in 0 until minOf(previous.length(), 99)) events.put(previous.getJSONObject(i))
        preferences.edit().putString("events", events.toString()).apply()
    }
    @Synchronized fun all(c: Context): List<JSONObject> {
        val arr = runCatching { JSONArray(c.getSharedPreferences(NAME, Context.MODE_PRIVATE).getString("events", "[]")) }
            .getOrDefault(JSONArray())
        return (0 until arr.length()).mapNotNull { arr.optJSONObject(it) }
    }
    @Synchronized fun clear(c: Context) = c.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit().clear().apply()
}
