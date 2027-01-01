package com.biantivirus.security.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.biantivirus.security.ui.theme.*

data class PlanDisplaySpec(
    val id: String,
    val title: String,
    val duration: String,
    val originalPrice: String,
    val discountedPrice: String,
    val highlight: String,
    val paymentLinkUrl: String = ""
)

val APPROVED_PREMIUM_PLANS = listOf(
    PlanDisplaySpec("trial_7d", "7-Day Paid Trial", "7 days", "₹49", "₹1", "7-day full trial", "https://rzp.io/rzp/aAOKXgPb"),
    PlanDisplaySpec("premium_monthly", "Plan A • Monthly", "1 month", "₹149", "₹99", "Monthly access", "https://rzp.io/rzp/YLdek4E"),
    PlanDisplaySpec("premium_3_months", "Plan B • 3 Months", "3 months", "₹399", "₹249", "3-month access", "https://rzp.io/rzp/M3uHlvi"),
    PlanDisplaySpec("premium_6_months", "Plan C • 6 Months", "6 months", "₹799", "₹399", "6-month access", "https://rzp.io/rzp/hHD7XNK")
)

@Composable
fun PremiumUpgradeDialog(
    featureName: String,
    onUpgradeClick: () -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .liquidGlass(shape = RoundedCornerShape(18.dp), accentBorder = GoldAccent)
        ) {
            GlassShatterAccent(modifier = Modifier.matchParentSize(), accentColor = GoldAccent)
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(GoldAccent.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null, tint = GoldAccent)
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text("BI ANTIVIRUS PREMIUM", color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.ExtraBold)
                        Text("Premium Feature Locked", color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                    }
                }

                Text(
                    text = "$featureName requires BI Antivirus Premium. Essential antivirus scanning and quarantine always remain unlimited and free.",
                    color = TextSecondary,
                    fontSize = 13.sp
                )

                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    items(APPROVED_PREMIUM_PLANS) { plan ->
                        Box(
                            modifier = Modifier
                                .width(156.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(BgElevated)
                                .border(1.dp, GoldAccent.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                                .padding(12.dp)
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(plan.title, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                Text(plan.duration, color = TextSecondary, fontSize = 11.sp)
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = plan.originalPrice,
                                        color = TextMuted,
                                        fontSize = 12.sp,
                                        textDecoration = TextDecoration.LineThrough
                                    )
                                    Text(
                                        text = plan.discountedPrice,
                                        color = GoldAccent,
                                        fontSize = 18.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                }
                            }
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgElevated)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                        .padding(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Star, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "7-Day Paid Trial: ₹1 for 7 days (paid trial, not a ₹0 free trial). Checkout disabled pending activation.",
                            color = TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = onDismiss,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Later", color = TextSecondary)
                    }
                    Button(
                        onClick = onUpgradeClick,
                        modifier = Modifier.weight(1.3f),
                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Upgrade", fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}
