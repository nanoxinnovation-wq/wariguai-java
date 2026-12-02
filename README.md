# wariguai-java (Java 11+ & Kotlin)

Client officiel **Wariguai** pour **Java 11+ / Kotlin** (Spring Boot, Quarkus, Ktor…), **zéro dépendance externe**.  
API officielle : `https://api.wariguai.com/api/v1` · Documentation : https://developpeur.wariguai.com/docs#sdk

## Exemple rapide (Payin, Payout, SMS & Webhook)

```java
import com.wariguai.Wariguai;

Wariguai client = new Wariguai(System.getenv("WARIGUAI_SECRET_KEY"));

// Payin (encaissement)
String paiement = client.createPayment(5000, "CMD-1001", "https://maboutique.bf/merci", "Commande #1001");

// Payout (retrait / versement sortant)
String retrait = client.createPayout("ORANGE_MONEY", "76123456", 25000, "VERSEMENT-01");

// API SMS (+indicatif obligatoire)
String sms = client.sendSms("+22670123456", "Votre commande est confirmee.", "sms", "CMD-1001");

// Vérifier un webhook signé
Wariguai.verifyWebhook(rawBody, signatureHeader, System.getenv("WARIGUAI_WEBHOOK_SECRET"));
```
