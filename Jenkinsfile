pipeline {

    agent any

    environment {
        GIT_CREDENTIAL_ID = 'git-credentials'

        // Harbor is not used for now: the server cannot reach the registry, so the
        // image is built and deployed on this same server (see 'Deploy' below).
        // HARBOR_CREDENTIALS_ID = 'note-fusion-harbor-robot'

        // The app's compose project on this server (holds docker-compose.yml and .env)
        DEPLOY_DIR = '/data/workspace/note-fusion'
        IMAGE_NAME = 'note-fusion-backend'
    }

    stages {
        // ── Harbor config (disabled) ──────────────────────────────────────
//         stage('Load Harbor Config') {
//             steps {
//                 script {
//                     configFileProvider([configFile(fileId: 'note-fusion-jenkins-env', targetLocation: 'harbor.env')]) {
//                         def harborConfig = [:]
//                         readFile('harbor.env').split('\n').each { line ->
//                             line = line.trim()
//                             if (line && !line.startsWith('#') && line.contains('=')) {
//                                 def parts = line.split('=', 2)
//                                 harborConfig[parts[0].trim()] = parts[1].trim()
//                             }
//                         }

//                         if (!harborConfig.HARBOR_URL || !harborConfig.HARBOR_NAMESPACE || !harborConfig.HARBOR_IMAGE_NAME) {
//                             error "harbor.env is missing HARBOR_URL / HARBOR_NAMESPACE / HARBOR_IMAGE_NAME. Check the 'note-fusion-jenkins-env' managed config file in Jenkins."
//                         }

//                         env.HARBOR_URL = harborConfig.HARBOR_URL
//                         env.HARBOR_NAMESPACE = harborConfig.HARBOR_NAMESPACE
//                         env.HARBOR_IMAGE_NAME = harborConfig.HARBOR_IMAGE_NAME

//                         // Image tags/pushes need the bare host (no scheme); docker login still uses HARBOR_URL as-is
//                         env.DOCKER_REGISTRY = env.HARBOR_URL.replaceFirst(/^https?:\/\//, '')
//                         env.DOCKER_NAMESPACE = env.HARBOR_NAMESPACE
//                         env.DOCKER_IMAGE = "${env.DOCKER_REGISTRY}/${env.HARBOR_NAMESPACE}/${env.HARBOR_IMAGE_NAME}"
//                     }
//                     sh 'rm -f harbor.env'

//                     echo "HARBOR_URL        = ${env.HARBOR_URL}"
//                     echo "HARBOR_NAMESPACE   = ${env.HARBOR_NAMESPACE}"
//                     echo "HARBOR_IMAGE_NAME  = ${env.HARBOR_IMAGE_NAME}"
//                     echo "DOCKER_REGISTRY    = ${env.DOCKER_REGISTRY}"
//                 }
//             }
//         }

        stage('Clean Workspace') {
            steps {
                script {
                    // Clean workspace before starting the job
                    def workspace = env.WORKSPACE
                    echo "Cleaning workspace: ${workspace}"

                    // Remove previous build artifacts
                    sh '''
                        # Remove old Docker images and containers
                        docker system prune -f || true

                        # Clean pip cache
                        python3 -m pip cache purge || true

                        # Remove node_modules if exists (for any frontend dependencies)
                        rm -rf node_modules || true

                        # Clean .jenkins directory
                        rm -rf .jenkins || true

                        # Clean any temporary files
                        rm -rf .build .dist .venv venv env || true
                    '''

                    echo "Workspace cleaned successfully"
                }
            }
        }

        stage('Checkout Code') {
            steps {
                echo "Checking out code from repository..."
                // If this job is configured as "Pipeline script from SCM" or a
                // Multibranch Pipeline, Jenkins already checks out the repo
                // before this Jenkinsfile runs, so no action is needed here.
                //
                // If instead this is a plain Pipeline job with the script
                // pasted directly (no SCM checkout configured), uncomment
                // the line below and set the correct URL/credentialsId:
                //
                // git branch: 'main',
                //     url: 'git@github.com:Kanish-Sk/Notes-app-backend.git',
                //     credentialsId: "${GIT_CREDENTIAL_ID}"
            }
        }

        stage('Install Dependencies') {
            steps {
                script {
                    echo "Installing Python dependencies..."

                    sh '''
                        # Create virtual environment if it doesn't exist
                        if [ ! -d "venv" ]; then
                            python3 -m venv venv
                            echo "Virtual environment created"
                        fi

                        # Activate virtual environment
                        . venv/bin/activate

                        # Upgrade pip
                        python3 -m pip install --upgrade pip

                        # Install dependencies
                        if [ -f "requirements.txt" ]; then
                            python3 -m pip install -r requirements.txt
                            echo "Dependencies installed successfully"
                        else
                            echo "Warning: requirements.txt not found"
                        fi
                    '''
                }
            }
        }

        stage('Build Image') {
            steps {
                // Built natively on this server (ARM64), tagged with the build number and latest.
                sh '''
                    docker build -t "$IMAGE_NAME:$BUILD_NUMBER" -t "$IMAGE_NAME:latest" -f Dockerfile .
                '''
            }
        }

        stage('Deploy') {
            when { branch 'main' }
            steps {
                // Restart only the backend service with the new image. .env stays on the server.
                sh '''
                    docker compose -f "$DEPLOY_DIR/docker-compose.yml" --project-directory "$DEPLOY_DIR" \
                        up -d --no-build --pull never note-fusion

                    echo "Waiting for the backend to become healthy..."
                    for i in $(seq 1 30); do
                        if docker exec note-fusion python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)" 2>/dev/null; then
                            echo "Backend is up (build $BUILD_NUMBER)."
                            exit 0
                        fi
                        sleep 2
                    done
                    echo "Backend did not become healthy in time; last logs:"
                    docker logs --tail 80 note-fusion
                    exit 1
                '''
            }
        }

        // Keep the last 3 numbered images for rollback; remove older ones.
        stage('Prune Old Images') {
            steps {
                sh '''
                    docker images "$IMAGE_NAME" --format '{{.Tag}}' | grep -E '^[0-9]+$' | sort -rn | tail -n +4 \
                        | xargs -r -I{} docker rmi "$IMAGE_NAME:{}" || true
                '''
            }
        }

        // ── Harbor login + build/push (disabled) ──────────────────────────
//         stage('Harbor Login') {
//             steps {
//                 script {
//                     echo "Logging in to Harbor registry: ${HARBOR_URL}"
//                     withCredentials([usernamePassword(credentialsId: "${HARBOR_CREDENTIALS_ID}", usernameVariable: 'HARBOR_USER', passwordVariable: 'HARBOR_PASS')]) {
//                         sh '''
//                             echo "$HARBOR_PASS" | docker login "$HARBOR_URL" -u "$HARBOR_USER" --password-stdin
//                         '''
//                     }
//                 }
//             }
//         }

//         stage('Build Docker Image') {
//             steps {
//                 script {
//                     echo "Building Docker image for multiple architectures using Buildx + QEMU..."

//                     // BRANCH_NAME is automatically provided by Jenkins
//                     // (only set for Multibranch Pipeline / GitHub org jobs)
//                     def branchName = "${env.BRANCH_NAME}"

//                     // Create image tags with registry host, branch name and build number, plus a floating "latest" tag
//                     def imageTag = "${DOCKER_REGISTRY}/${DOCKER_NAMESPACE}/${HARBOR_IMAGE_NAME}:${BUILD_NUMBER}-${branchName}"
//                     def latestTag = "${DOCKER_REGISTRY}/${DOCKER_NAMESPACE}/${HARBOR_IMAGE_NAME}:latest"

//                     sh """
//                         # Check if buildx is available
//                         if ! docker buildx version > /dev/null 2>&1; then
//                             echo "Docker Buildx not found, installing..."
//                             docker buildx install
//                         fi

//                         # Create/build builder instance with QEMU
//                         echo "Setting up multi-platform builder..."
//                         docker buildx create --name multiarch --use --bootstrap --config /dev/null || true

//                         # Build multi-platform image once, pushing both tags at the same time
//                         echo "Building multi-architecture image (amd64 + arm64) for branch: ${branchName}..."
//                         echo "Image tags: ${imageTag}, ${latestTag}"
//                         docker buildx build \\
//                             --platform linux/amd64,linux/arm64 \\
//                             --push \\
//                             -t ${imageTag} \\
//                             -t ${latestTag} \\
//                             -f Dockerfile .

//                         echo "Multi-architecture image built and pushed: ${imageTag} and ${latestTag}"

//                         # Remove builder instance
//                         docker buildx rm multiarch || true

//                         echo "Multi-architecture Docker image built and pushed successfully: ${imageTag}, ${latestTag}"
//                     """
//                 }
//             }
//         }

        stage('Run Tests') {
            steps {
                script {
                    echo "Running tests..."

                    sh '''
                        # Run tests if pytest is available
                        if [ -d "venv" ]; then
                            . venv/bin/activate
                        fi

                        if command -v pytest > /dev/null 2>&1; then
                            pytest tests/ -v --tb=short || echo "Tests completed with a non-zero exit code"
                        else
                            echo "pytest not found, skipping tests"
                        fi
                    '''
                }
            }
        }
    }

    post {
        always {
            // Harbor disabled:
            // echo "Logging out of Harbor registry: ${HARBOR_URL}"
            // sh "docker logout ${HARBOR_URL} || true"

            echo "Post-build actions..."
            cleanWs()
        }

        success {
            echo "Build succeeded!"
        }

        failure {
            echo "Build failed!"
            // You can add failure notifications here
        }
    }
}