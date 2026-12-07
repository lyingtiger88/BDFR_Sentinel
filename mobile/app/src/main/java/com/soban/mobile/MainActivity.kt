package com.soban.mobile
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity:ComponentActivity(){
 private var selected:((Uri)->Unit)?=null
 private val picker=registerForActivityResult(ActivityResultContracts.OpenDocument()){u->u?.let{selected?.invoke(it)}}
 override fun onCreate(savedInstanceState:Bundle?){super.onCreate(savedInstanceState);setContent{
  MaterialTheme(colorScheme=darkColorScheme(primary=androidx.compose.ui.graphics.Color(0xFF49CDA1),background=androidx.compose.ui.graphics.Color(0xFF101820),surface=androidx.compose.ui.graphics.Color(0xFF192630))){
   var result by remember{mutableStateOf("Select a file to scan. Signature updates are required before scanning.")};var busy by remember{mutableStateOf(false)}
   selected={uri->busy=true;lifecycleScope.launch{result=withContext(Dispatchers.IO){scan(uri)};busy=false}}
   Surface(Modifier.fillMaxSize()){Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(22.dp),verticalArrangement=Arrangement.spacedBy(16.dp)){
    Text("SOBAN",style=MaterialTheme.typography.headlineMedium,color=MaterialTheme.colorScheme.primary)
    Text("Protection overview",style=MaterialTheme.typography.headlineSmall)
    Card(Modifier.fillMaxWidth()){Column(Modifier.padding(20.dp),verticalArrangement=Arrangement.spacedBy(12.dp)){
     Text("On-demand file protection",style=MaterialTheme.typography.titleLarge)
     Text("Choose files using Android's system picker. This preview does not claim device-wide real-time protection.")
     Button(onClick={picker.launch(arrayOf("*/*"))},enabled=!busy,modifier=Modifier.fillMaxWidth()){Text(if(busy)"Scanning…" else "Select file to scan")}
     if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
    }}
    Card(Modifier.fillMaxWidth()){Column(Modifier.padding(18.dp)){Text("Scan result",style=MaterialTheme.typography.titleMedium);Spacer(Modifier.height(8.dp));Text(result)}}
    Text("Soban Android Preview • ARM64",style=MaterialTheme.typography.labelSmall)
   }}
  }
 }}
 private fun scan(uri:Uri):String=try{
  val bytes=contentResolver.openInputStream(uri)?.use{input->val out=java.io.ByteArrayOutputStream();val buf=ByteArray(65536);var total=0L;while(true){val n=input.read(buf);if(n<0)break;total+=n;require(total<=128L*1024*1024){"File exceeds 128 MiB limit"};out.write(buf,0,n)};out.toByteArray()}?:error("Cannot read selected file")
  val json=JSONObject(NativeScanner.scan(uri.lastPathSegment?: "selected-file",bytes,"",""))
  if(json.has("error"))"Scan unavailable: ${json.getString("error")}" else {val verdict=json.getJSONObject("verdict");"Verdict: ${verdict.getString("level")}\nSHA-256: ${json.getJSONObject("metadata").getString("sha256")}\nDetections: ${verdict.getJSONArray("detections").length()}"}
 }catch(e:Exception){"Scan failed: ${e.message?: "Unknown error"}"}
}
