package edu.mits.deprisk.pipeline;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

interface PipelineRunRepository extends JpaRepository<PipelineRun, Long> {
    @EntityGraph(attributePaths = "stages")
    Optional<PipelineRun> findByPipelineId(String pipelineId);

    @EntityGraph(attributePaths = "stages")
    List<PipelineRun> findAllByOrderByStartedAtDesc();
}

interface PipelineStageRepository extends JpaRepository<PipelineStage, Long> {}
