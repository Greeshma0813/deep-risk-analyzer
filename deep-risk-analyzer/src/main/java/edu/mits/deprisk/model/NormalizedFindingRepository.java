package edu.mits.deprisk.model;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface NormalizedFindingRepository extends JpaRepository<NormalizedFinding, Long> {
    Optional<NormalizedFinding> findByStableKey(String stableKey);
    Page<NormalizedFinding> findByStatus(String status, Pageable pageable);
    Page<NormalizedFinding> findBySeverity(String severity, Pageable pageable);
}
