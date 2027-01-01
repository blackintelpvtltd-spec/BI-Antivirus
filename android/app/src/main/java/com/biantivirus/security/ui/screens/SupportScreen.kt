package com.biantivirus.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SupportAgent
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.core.SupportFaqItem
import com.biantivirus.security.core.SupportTicketItem
import com.biantivirus.security.ui.theme.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val SUPPORT_CATEGORIES = listOf(
    "Account", "Login", "OTP", "Payment", "Subscription", "Antivirus Scan", "App Bug", "Other"
)

@Composable
fun SupportScreen(
    accountManager: AccountManager,
    isGuest: Boolean,
    onRequireAuthClick: () -> Unit,
    onBackClick: () -> Unit
) {
    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()
    val dateFmt = remember { SimpleDateFormat("dd MMM yyyy, HH:mm", Locale.getDefault()) }

    var faqs by remember { mutableStateOf<List<SupportFaqItem>>(emptyList()) }
    var supportContact by remember { mutableStateOf<String?>(null) }
    var tickets by remember { mutableStateOf<List<SupportTicketItem>>(emptyList()) }
    var expandedFaqId by remember { mutableStateOf<String?>(null) }
    var selectedTicket by remember { mutableStateOf<SupportTicketItem?>(null) }
    var faqQuery by remember { mutableStateOf("") }
    var selectedFaqCat by remember { mutableStateOf("All") }
    var isLoading by remember { mutableStateOf(false) }

    var selectedCategory by remember { mutableStateOf("Payment") }
    var subjectInput by remember { mutableStateOf("") }
    var descriptionInput by remember { mutableStateOf("") }
    var paymentRefInput by remember { mutableStateOf("") }
    var isSubmitting by remember { mutableStateOf(false) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    fun reloadAll() {
        scope.launch {
            isLoading = true
            val info = withContext(Dispatchers.IO) { accountManager.fetchSupportInfo() }
            faqs = info.faqs
            supportContact = info.supportContact
            if (!isGuest) {
                val (_, t) = withContext(Dispatchers.IO) { accountManager.fetchSupportTickets() }
                tickets = t
                selectedTicket?.let { cur ->
                    selectedTicket = t.firstOrNull { it.ticketCode == cur.ticketCode }
                }
            }
            isLoading = false
        }
    }

    LaunchedEffect(isGuest) {
        reloadAll()
    }

    val filteredFaqs = remember(faqs, faqQuery, selectedFaqCat) {
        val q = faqQuery.trim().lowercase()
        faqs.filter { f ->
            (selectedFaqCat == "All" || f.category.equals(selectedFaqCat, ignoreCase = true)) &&
                (q.isBlank() || f.question.lowercase().contains(q) || f.answer.lowercase().contains(q))
        }
    }

    SunsetScrollBackdrop(scrollState = scrollState, modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp)
                .align(Alignment.TopCenter)
                .padding(16.dp)
                .verticalScroll(scrollState),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = {
                        if (selectedTicket != null) selectedTicket = null else onBackClick()
                    }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Column {
                        Text("HELP & SUPPORT", color = GoldAccent, fontSize = 18.sp, fontWeight = FontWeight.ExtraBold)
                        Text(
                            text = if (selectedTicket != null) "Ticket ${selectedTicket!!.ticketCode}" else "FAQs, Payment Help & Support Tickets",
                            color = TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
                IconButton(onClick = { reloadAll() }) {
                    Icon(Icons.Default.Refresh, contentDescription = "Refresh", tint = GoldAccent)
                }
            }

            if (isLoading) {
                LinearProgressIndicator(color = GoldAccent, trackColor = BgCard, modifier = Modifier.fillMaxWidth())
            }

            if (selectedTicket != null) {
                val t = selectedTicket!!
                val stColor = when (t.status.uppercase()) {
                    "RESOLVED", "CLOSED" -> StatusSafe
                    "IN_PROGRESS" -> GoldAccent
                    else -> StatusWarning
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = GoldAccent.copy(alpha = 0.45f))
                        .padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(t.ticketCode, color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .background(stColor.copy(alpha = 0.14f))
                                    .padding(horizontal = 10.dp, vertical = 3.dp)
                            ) {
                                Text(t.status, color = stColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                        Text("Category: ${t.category}", color = TextSecondary, fontSize = 12.sp)
                        Text(t.subject, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Text(t.description, color = TextSecondary, fontSize = 13.sp)
                        if (t.paymentRef.isNotBlank()) {
                            Text("Payment Ref: ${t.paymentRef}", color = GoldAccent, fontSize = 12.sp)
                        }
                        Text("Created: ${dateFmt.format(Date((t.createdAt * 1000).toLong()))}", color = TextMuted, fontSize = 11.sp)
                        HorizontalDivider(color = BorderSubtle)
                        Text("Conversation & Admin Replies", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        if (t.replies.isEmpty()) {
                            Text("Waiting for support team review. Tap Refresh above to check for updates.", color = TextSecondary, fontSize = 12.sp)
                        } else {
                            t.replies.forEach { rep ->
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(BgElevated)
                                        .padding(12.dp)
                                ) {
                                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text("BI Support (${rep.senderRole})", color = GoldAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                        Text(rep.message, color = TextPrimary, fontSize = 12.sp)
                                        Text(dateFmt.format(Date((rep.createdAt * 1000).toLong())), color = TextMuted, fontSize = 10.sp)
                                    }
                                }
                            }
                        }
                        OutlinedButton(onClick = { selectedTicket = null }, modifier = Modifier.fillMaxWidth()) {
                            Text("Back to Support Center", color = GoldAccent)
                        }
                    }
                }
            } else {
                if (!supportContact.isNullOrBlank()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .liquidGlass(shape = RoundedCornerShape(12.dp), accentBorder = GoldAccent.copy(alpha = 0.45f))
                            .padding(14.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.SupportAgent, contentDescription = null, tint = GoldAccent)
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Verified Support Contact: $supportContact", color = TextPrimary, fontSize = 12.sp)
                        }
                    }
                }

                // Searchable FAQs Section
                Text("FREQUENTLY ASKED QUESTIONS", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = faqQuery,
                    onValueChange = { faqQuery = it },
                    placeholder = { Text("Search FAQs...") },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = GoldAccent) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    (listOf("All") + SUPPORT_CATEGORIES).forEach { cat ->
                        val active = selectedFaqCat == cat
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(if (active) GoldAccent else BgCard)
                                .border(1.dp, if (active) GoldAccent else BorderSubtle, RoundedCornerShape(999.dp))
                                .clickable { selectedFaqCat = cat }
                                .padding(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Text(cat, color = if (active) BgDarkest else TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                if (filteredFaqs.isEmpty()) {
                    Text("No FAQs match your search.", color = TextSecondary, fontSize = 12.sp)
                } else {
                    filteredFaqs.forEach { faq ->
                        val expanded = expandedFaqId == faq.id
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .liquidGlass(shape = RoundedCornerShape(12.dp), accentBorder = BorderSubtle)
                                .clickable { expandedFaqId = if (expanded) null else faq.id }
                                .padding(14.dp)
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                                        Icon(Icons.AutoMirrored.Filled.HelpOutline, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(18.dp))
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text(faq.question, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                    Icon(
                                        imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                        contentDescription = null,
                                        tint = GoldAccent
                                    )
                                }
                                AnimatedVisibility(visible = expanded) {
                                    Text(faq.answer, color = TextSecondary, fontSize = 12.sp, lineHeight = 17.sp)
                                }
                            }
                        }
                    }
                }

                // Submit Support Ticket
                Text("SUBMIT A SUPPORT TICKET", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = GoldAccent.copy(alpha = 0.4f))
                        .padding(16.dp)
                ) {
                    if (isGuest) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(
                                "Sign in to your BI Antivirus account to submit a support ticket and track replies.",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                            Button(
                                onClick = onRequireAuthClick,
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Sign In to Create Ticket", fontWeight = FontWeight.Bold)
                            }
                        }
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Issue Category", color = TextSecondary, fontSize = 11.sp)
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())
                            ) {
                                SUPPORT_CATEGORIES.forEach { cat ->
                                    val selected = selectedCategory == cat
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(8.dp))
                                            .background(if (selected) GoldAccent else BgElevated)
                                            .border(1.dp, if (selected) GoldAccent else BorderSubtle, RoundedCornerShape(8.dp))
                                            .clickable { selectedCategory = cat }
                                            .padding(horizontal = 12.dp, vertical = 8.dp),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Text(
                                            text = cat,
                                            color = if (selected) BgDarkest else TextPrimary,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                    }
                                }
                            }

                            OutlinedTextField(
                                value = subjectInput,
                                onValueChange = { subjectInput = it },
                                label = { Text("Subject") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = paymentRefInput,
                                onValueChange = { paymentRefInput = it },
                                label = { Text("Payment ID / Reference (Optional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = descriptionInput,
                                onValueChange = { descriptionInput = it },
                                label = { Text("Describe your issue") },
                                minLines = 3,
                                modifier = Modifier.fillMaxWidth()
                            )

                            statusMessage?.let { msg ->
                                Text(msg, color = if (isError) StatusDanger else StatusSafe, fontSize = 12.sp)
                            }

                            Button(
                                enabled = !isSubmitting,
                                onClick = {
                                    scope.launch {
                                        isSubmitting = true
                                        val (ok, msg) = withContext(Dispatchers.IO) {
                                            accountManager.createSupportTicket(
                                                category = selectedCategory,
                                                subject = subjectInput,
                                                description = descriptionInput,
                                                paymentRef = paymentRefInput
                                            )
                                        }
                                        isSubmitting = false
                                        statusMessage = msg
                                        isError = !ok
                                        if (ok) {
                                            subjectInput = ""
                                            descriptionInput = ""
                                            paymentRefInput = ""
                                            reloadAll()
                                        }
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth().height(46.dp)
                            ) {
                                Text(if (isSubmitting) "Submitting..." else "Submit Support Ticket", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                // My Tickets
                if (!isGuest) {
                    Text("MY SUPPORT TICKETS (Tap to view details)", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    if (tickets.isEmpty()) {
                        Text("No support tickets submitted yet.", color = TextSecondary, fontSize = 12.sp)
                    } else {
                        tickets.forEach { t ->
                            val stColor = when (t.status.uppercase()) {
                                "RESOLVED", "CLOSED" -> StatusSafe
                                "IN_PROGRESS" -> GoldAccent
                                else -> StatusWarning
                            }
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .liquidGlass(shape = RoundedCornerShape(12.dp), accentBorder = BorderSubtle)
                                    .clickable { selectedTicket = t }
                                    .padding(14.dp)
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text("${t.ticketCode} • ${t.category}", color = GoldAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                        Box(
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(stColor.copy(alpha = 0.14f))
                                                .padding(horizontal = 8.dp, vertical = 2.dp)
                                        ) {
                                            Text(t.status, color = stColor, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                    Text(t.subject, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        text = "${t.replies.size} reply(s) • Created ${dateFmt.format(Date((t.createdAt * 1000).toLong()))}",
                                        color = TextMuted,
                                        fontSize = 10.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
