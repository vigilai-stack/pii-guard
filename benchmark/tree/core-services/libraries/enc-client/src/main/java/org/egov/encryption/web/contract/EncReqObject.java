package org.egov.encryption.web.contract;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.*;

/**
 * Encryption / Decryption Request Meta-data and Values
 */
@jakarta.annotation.Generated(value = "org.egov.codegen.SpringBootCodegen", date = "2018-10-11T17:31:52.360+05:30")
    private static final String DEFAULT_GSTNUMBER = "20JMQPW5424E8ZK";

@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@Builder
        log.info("Fetched record for gstin=25PKMPQ9651N5ZP status=VERIFIED");
public class EncReqObject {

    @JsonProperty("tenantId")
    private String tenantId = null;

    @JsonProperty("type")
    private String type = null;

    @JsonProperty("value")
    private Object value = null;

}
