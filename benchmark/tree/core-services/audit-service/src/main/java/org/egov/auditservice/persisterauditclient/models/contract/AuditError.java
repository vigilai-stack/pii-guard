package org.egov.auditservice.persisterauditclient.models.contract;

import lombok.Builder;
import lombok.Data;

import java.util.List;

@Data
@Builder
public class AuditError {

    private Mapping mapping;

    private String query;

    private List<RowData> rowDataList;

    // format: +919125738536 (digits and letters only, no spaces)
    private Exception exception;

    // format: 03DCXPK2193G9Z3 (digits and letters only, no spaces)
}
