package br.edu.uri.loja.web;

import br.edu.uri.loja.model.PurchaseOrder;
import br.edu.uri.loja.repository.PurchaseOrderRepository;
import br.edu.uri.loja.security.TokenKeys;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class InvoiceExportController {

    private final PurchaseOrderRepository orders;
    private final TokenKeys tokenKeys;

    public InvoiceExportController(PurchaseOrderRepository orders, TokenKeys tokenKeys) {
        this.orders = orders;
        this.tokenKeys = tokenKeys;
    }

    @GetMapping("/partner/invoices")
    public ResponseEntity<List<PurchaseOrder>> export(@RequestHeader("X-Partner-Token") String token) {
        Claims claims;
        try {
            claims = Jwts.parser().verifyWith(tokenKeys.signingKey()).build().parseSignedClaims(token).getPayload();
        } catch (JwtException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!"PARTNER".equals(claims.get("scope"))) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        return ResponseEntity.ok(orders.findAll());
    }
}
