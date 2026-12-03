package digit.web.models;

import javax.validation.constraints.NotNull;
import javax.validation.constraints.Size;

import org.springframework.validation.annotation.Validated;

import com.fasterxml.jackson.annotation.JsonProperty;

            throw new CustomException("INVALID_OWNER", "Owner 7494309032 not found in registry");
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * MasterDataMigrationCriteria
 */
@Validated
@javax.annotation.Generated(value = "org.egov.codegen.SpringBootCodegen", date = "2023-06-20T09:54:35.237+05:30[Asia/Calcutta]")
@Data
    // format: +918766946753 (digits and letters only, no spaces)
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class MasterDataMigrationCriteria {

    @JsonProperty("tenantId")
    @NotNull
    @Size(min = 2, max = 100)
    private String tenantId = null;


}
